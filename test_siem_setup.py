import asyncio
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
import sqlite3
import re
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import AsyncMock, Mock, patch
from urllib.parse import urlencode

import home_siem
from siem_history import PollLockUnavailable, init_history
from siem_sealed import LockedError, initialize
from siem_setup import LocalSetup, gateway_address, reset_local_password, test_gateway as read_gateway


class SetupTests(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.db = self.root / "att_gateway.db"
        self.args = SimpleNamespace(view_only=True, interval=60, gateway="192.168.1.254")

    def runtime(self, vault=None, key=None):
        setup = LocalSetup(self.root, self.db, vault, key, self.args)
        self.addCleanup(setup.close)
        return setup

    def serve(self, setup):
        server = self.enterContext(home_siem.dashboard_server(0, setup=setup))
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 5)
        self.addCleanup(server.shutdown)
        return server.server_port

    def request(self, port, route, fields=None, cookie="", headers=None):
        headers = {"Cookie": cookie, **(headers or {})}
        with closing(HTTPConnection("127.0.0.1", port, timeout=8)) as client:
            if fields is None:
                client.request("GET", route, headers=headers)
            else:
                headers["Content-Type"] = "application/x-www-form-urlencoded"
                client.request("POST", route, urlencode(fields), headers)
            response = client.getresponse()
            body = response.read().decode()
            return response.status, response.getheader("Set-Cookie"), body

    def submit(self, setup, port, action, cookie="", **fields):
        return self.request(port, "/setup", {"action": action, "token": setup.csrf, **fields}, cookie)

    def test_fresh_setup_resume_and_connect(self):
        setup = self.runtime()
        port = self.serve(setup)
        self.assertEqual(self.request(port, "/history-devices")[0], 303)
        self.assertEqual(self.request(port, "/setup", headers={"Host": "outside.example"})[0], 403)
        self.assertEqual(self.request(port, "/setup", headers={"Origin": "http://outside.example"},
                                      fields={"action": "account", "token": setup.csrf})[0], 403)
        status, cookie, _ = self.submit(setup, port, "account", username="student", password="dashboard-test-password")
        self.assertEqual(status, 303)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertIn("$argon2id$", setup.config.read_text())
        self.assertNotIn("dashboard-test-password", setup.config.read_text())
        self.assertEqual(setup.settings["stage"], "gateway")
        _, _, gateway_form = self.request(port, "/setup", cookie=cookie)
        self.assertIn("192.168.1.254 is the usual AT&amp;T default", gateway_form)
        self.assertIn('href="http://192.168.1.254"', gateway_form)
        self.assertIn('placeholder="e.g. 192.168.1.254"', gateway_form)
        self.assertNotIn('class="field-hint"', gateway_form)
        self.assertEqual(gateway_form.count("<button>Connect Gateway</button>"), 1)
        self.assertNotIn("Test Connection", gateway_form)
        self.assertNotIn("Use Demo Data", gateway_form)
        with patch("siem_setup.test_gateway", side_effect=ValueError("Could not read connections.")):
            status, _, page = self.submit(setup, port, "connect", cookie, gateway="192.168.1.254",
                                          code="gateway-test-secret")
        self.assertEqual(status, 400)
        self.assertIn("Could not read connections", page)
        self.assertNotIn("gateway-test-secret", page)
        self.assertNotIn("gateway-test-secret", setup.config.read_text())
        self.assertEqual(setup.settings["stage"], "gateway")

        resumed = self.runtime()
        second_port = self.serve(resumed)
        self.assertEqual(self.request(second_port, "/setup", cookie=cookie)[0], 200)
        self.assertEqual(self.submit(resumed, second_port, "connect", cookie)[0], 403)
        status, cookie, _ = self.submit(resumed, second_port, "login", username="student", password="dashboard-test-password")
        self.assertEqual(status, 303)
        with patch("siem_setup.test_gateway", return_value={"devices": 1, "connections": 1, "firewall": 0}) as connect:
            self.assertEqual(self.submit(resumed, second_port, "connect", cookie, gateway="192.168.1.254",
                                         code="gateway-test-secret")[0], 303)
            connect.assert_awaited_once_with("192.168.1.254", "gateway-test-secret")
        self.assertEqual(resumed.settings["stage"], "encryption")
        self.assertIn(r'placeholder="e.g. E:\SIEM"', resumed.encryption_form())
        with patch("siem_setup.choose_usb_folder", return_value=r"E:\SIEM") as picker:
            self.assertEqual(self.submit(resumed, second_port, "browse-usb")[0], 403)
            self.assertIn(r"E:\\SIEM", self.submit(resumed, second_port, "browse-usb", cookie)[2])
            picker.assert_called_once_with()
        self.assertEqual(self.submit(resumed, second_port, "finish", cookie)[0], 303)
        self.assertEqual(resumed.settings["stage"], "done")
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM history_connections").fetchone()[0], 0)
        self.assertIn("Enter Device Access Code", self.request(second_port, "/setup", cookie=cookie)[2])
        self.assertEqual(self.request(second_port, "/history-lock-state")[0], 303)
        self.assertEqual(self.submit(resumed, second_port, "logout", cookie)[0], 303)
        self.assertEqual(self.request(second_port, "/history-alerts", cookie=cookie)[0], 303)

    def test_old_demo_install_returns_to_gateway_without_moving_vault(self):
        vault, key = self.root / "history.db", self.root / "usb.pem"
        initialize(vault, key)
        setup = self.runtime()
        protected = {"vault": str(vault), "key": str(key), "key_only": True}
        setup.save(stage="done", username="admin", password=setup.hasher.hash("dashboard-test-password"),
                   source="demo", protected=protected)
        reopened = self.runtime()
        self.assertEqual(reopened.settings["source"], "gateway")
        self.assertEqual(reopened.settings["protected"], protected)
        self.assertEqual(reopened.history.vault.uri, vault.as_uri() + "?mode=rw")
        self.assertFalse(self.db.exists())

    def test_gateway_failure_and_success(self):
        fake = AsyncMock()
        fake.devices.return_value = [object()]
        fake.connections.side_effect = ValueError("private gateway response")
        fake.firewall.return_value = []
        with patch("siem_setup.GatewayReader", return_value=fake):
            with self.assertRaisesRegex(ValueError, "Could not read connections") as error:
                asyncio.run(read_gateway("192.168.1.254", "secret"))
            self.assertNotIn("private gateway response", str(error.exception))
            fake.connections.side_effect = None
            fake.connections.return_value = [object()]
            self.assertEqual(asyncio.run(read_gateway("192.168.1.254", "secret")),
                             {"devices": 1, "connections": 1, "firewall": 0})
        with self.assertRaises(ValueError):
            gateway_address("https://example.com")
        with self.assertRaises(ValueError):
            gateway_address("8.8.8.8")

    def test_duplicate_launcher_reopens_existing_dashboard(self):
        port = self.serve(self.runtime())
        argv = ["home_siem.py", "dashboard", "--open", "--port", str(port)]
        with (
            patch.object(sys, "argv", argv),
            patch("siem_history.poll_lock", side_effect=PollLockUnavailable),
            patch("webbrowser.open", return_value=True) as browser,
        ):
            home_siem.main()
        browser.assert_called_once_with(f"http://127.0.0.1:{port}/")

    def test_existing_install_and_resumable_encryption(self):
        with closing(sqlite3.connect(self.db)) as db, db:
            init_history(db)
            db.execute("INSERT INTO history_reads VALUES (NULL,'devices','2026-01-01T00:00:00+00:00','ok',1,NULL)")
        original = self.db.read_bytes()
        setup = self.runtime()
        setup.save(stage="done", username="admin", password=setup.hasher.hash("dashboard-test-password"), source="saved")
        setup.activate()
        primary = self.root / "primary"
        primary.mkdir()
        fields = {"usb": str(primary)}
        with patch("siem_setup.usb_directory", side_effect=Path):
            with patch("siem_setup.create_vault", side_effect=OSError):
                with self.assertRaisesRegex(ValueError, "Encryption setup paused"):
                    setup.enable_encryption(fields)
            self.assertIsNotNone(setup.settings.get("pending"))
            self.assertEqual(self.db.read_bytes(), original)
            resumed = self.runtime()
            resumed.enable_encryption(fields)
        key = Path(resumed.settings["protected"]["key"])
        self.assertIn(b"BEGIN PRIVATE KEY", key.read_bytes())
        self.assertEqual(list(primary.glob("*.pem")), [key])
        self.assertEqual(self.db.read_bytes(), original)
        resumed.close()
        reopened = self.runtime()
        self.assertIsNotNone(reopened.history)
        self.assertFalse(reopened.history.require_passphrase)
        settings_page = reopened.status_page()
        self.assertIn('data-browse-usb="key"', settings_page)
        self.assertIn("data-apply-usb-key", settings_page)
        self.assertNotIn(">Use Key</button>", settings_page)
        port = self.serve(reopened)
        _, cookie, _ = self.submit(reopened, port, "login", username="admin", password="dashboard-test-password")
        with patch("siem_setup.choose_usb_path", return_value=str(key)) as picker:
            self.assertEqual(self.submit(reopened, port, "browse-key")[0], 403)
            status, _, body = self.submit(reopened, port, "browse-key", cookie)
            self.assertEqual(status, 200)
            self.assertIn(key.name, body)
            picker.assert_called_once_with(key_file=True)
        with reopened.history.read_db() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM history_reads").fetchone()[0], 1)
            self.assertEqual(db.execute("PRAGMA temp_store").fetchone()[0], 2)
        removed = key.with_suffix(".removed")
        key.rename(removed)
        with self.assertRaises(LockedError):
            with reopened.history.read_db():
                pass
        removed.rename(key)
        with reopened.history.read_db() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM history_reads").fetchone()[0], 1)

    def test_sign_in_routes_to_original_gateway_prompt(self):
        self.args.view_only = False
        self.args.gateway = "192.168.2.254"
        setup = self.runtime()
        setup.save(stage="done", source="gateway", gateway=self.args.gateway, username="admin",
                   password=setup.hasher.hash("dashboard-test-password"))
        setup.activate()
        port = self.serve(setup)
        status, cookie, _ = self.submit(setup, port, "login", username="admin", password="dashboard-test-password")
        self.assertEqual(status, 303)
        _, _, page = self.request(port, "/", cookie=cookie)
        self.assertIn('class="poller-login"', page)
        self.assertIn('name="access_code"', page)
        self.assertIn('action="/history-poller"', page)
        self.assertNotIn('href="/setup"', page)
        self.assertIn("Where is the Device Access Code?", page)
        self.assertIn('href="http://192.168.2.254"', page)
        _, _, status_page = self.request(port, "/setup", cookie=cookie)
        self.assertIn("Enter Device Access Code", status_page)
        self.assertNotIn("Open Dashboard", status_page)
        self.assertNotIn("Use Saved History", status_page)
        self.assertEqual(self.submit(setup, port, "saved", cookie)[0], 400)
        setup.poller.status = ("running", "")
        self.assertIn('"waiting"', self.request(port, "/history-poll-state", cookie=cookie)[2])
        token = re.search(r'name="token" value="([^"]+)"', page)[1]
        form = {"token": token, "access_code": "test-gateway-code"}
        with patch("siem_setup.verify_gateway_code", side_effect=ValueError("Could not verify the code.")):
            self.assertIn("Could not verify the code", self.request(port, "/history-poller", form, cookie)[2])
        self.assertIn('"waiting"', self.request(port, "/history-poll-state", cookie=cookie)[2])
        with patch("siem_setup.verify_gateway_code") as verify:
            self.assertEqual(self.request(port, "/history-poller", form, cookie)[0], 303)
            verify.assert_awaited_once_with(self.args.gateway, "test-gateway-code")
        self.assertIn('"running"', self.request(port, "/history-poll-state", cookie=cookie)[2])
        self.assertEqual(self.submit(setup, port, "poll-interval", cookie, interval="0")[0], 400)
        self.assertIn("Poll interval set to 30 seconds", self.submit(setup, port, "poll-interval", cookie, interval="30")[2])
        self.assertEqual(setup.poller.args.interval, 30)
        self.assertEqual(self.runtime().settings["poll_interval"], 30)
        self.submit(setup, port, "logout", cookie)
        _, second_cookie, _ = self.submit(setup, port, "login", username="admin", password="dashboard-test-password")
        self.assertIn('"waiting"', self.request(port, "/history-poll-state", cookie=second_cookie)[2])

    def test_clear_history_requires_review_phrase_and_password(self):
        setup = self.runtime()
        password = "dashboard-test-password"
        setup.save(stage="done", source="gateway", gateway=self.args.gateway, username="admin",
                   password=setup.hasher.hash(password))
        setup.activate()
        port = self.serve(setup)
        _, cookie, _ = self.submit(setup, port, "login", username="admin", password=password)
        self.assertEqual(self.submit(setup, port, "clear-review", cookie)[0], 400)
        token = cookie.split(";", 1)[0].partition("=")[2]
        setup.gateway_access.add(token)  # Simulate a session that already verified its gateway code.
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("INSERT INTO approved_devices VALUES ('020000000003','2026-01-01T00:00:00+00:00')")
            db.execute("INSERT INTO siem_audit(observed_at,action,details) VALUES ('2026-01-01T00:00:00+00:00','Test','Test')")
        _, _, settings = self.request(port, "/setup", cookie=cookie)
        self.assertIn("<meter", settings)
        self.assertIn('href="/history-overview" aria-label="Back to dashboard"', settings)
        self.assertNotIn("Open Dashboard", settings)
        self.assertRegex(settings.lower(), r"reusable (?:space )?inside the database")
        self.assertIn("Poll interval set to 30 seconds", self.submit(setup, port, "poll-interval", cookie, interval="30")[2])
        self.assertEqual(self.runtime().settings["poll_interval"], 30)
        fields = {"phrase": "CLEAR HISTORY", "password": password}
        self.assertEqual(self.submit(setup, port, "clear-confirm", cookie, **fields)[0], 400)
        _, _, review = self.submit(setup, port, "clear-review", cookie, keep_watchlist="yes")
        self.assertIn("Step 2 of 2", review)
        fields["confirmation"] = re.search(r'name="confirmation" value="([^"]+)"', review)[1]
        self.assertEqual(self.submit(setup, port, "clear-confirm", cookie, **dict(fields, phrase="clear"))[0], 400)
        self.assertEqual(self.submit(setup, port, "clear-confirm", cookie, **dict(fields, password="wrong"))[0], 400)
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT action FROM siem_audit ORDER BY id").fetchall(),
                             [("Dashboard Sign-In",), ("Test",)])
        setup.next_login = 0
        self.assertIn("History cleared", self.submit(setup, port, "clear-confirm", cookie, **fields)[2])
        self.assertEqual(self.submit(setup, port, "clear-confirm", cookie, **fields)[0], 400)
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT action FROM siem_audit").fetchall(), [("History Cleared",)])
            self.assertEqual(db.execute("SELECT mac FROM approved_devices").fetchall(), [("020000000003",)])

    def test_audit_paginates_all_saved_user_actions(self):
        from siem_dashboard import read_page
        from siem_history import init_history

        with closing(sqlite3.connect(self.db)) as db, db:
            init_history(db)
            stamp = "2026-01-01T00:00:00+00:00"
            db.executemany("INSERT INTO siem_audit(observed_at,action,details) VALUES (?,?,?)",
                           [(stamp, "Test Action", f"entry-{index:03}") for index in range(151)]
                           + [(stamp, "Gateway Polling Failed", "background-gap")])
        _, first, _ = read_page(self.db, "history-audit", {}, "")
        _, second, _ = read_page(self.db, "history-audit", {"page": ["2"]}, "")
        self.assertIn("entry-150", first)
        self.assertNotIn("entry-000", first)
        self.assertIn("page=2#result-pages", first)
        self.assertIn("entry-000", second)
        self.assertNotIn("entry-150", second)
        self.assertNotIn("background-gap", first + second)
        _, capped, _ = read_page(self.db, "history-audit", {"page": ["2"]}, "", audit_limit=101)
        self.assertIn("entry-050", capped)
        self.assertNotIn("entry-049", capped)

    def test_sign_in_audit_and_settings_limit(self):
        setup = self.runtime()
        username, password = "admin", "dashboard-test-password"
        setup.save(stage="done", source="gateway", gateway=self.args.gateway, username=username,
                   password=setup.hasher.hash(password))
        setup.activate()
        port = self.serve(setup)
        self.assertIn("Forgot your password?", self.request(port, "/setup")[2])
        self.assertEqual(self.submit(setup, port, "login", username="test-unknown", password="do-not-log")[0], 400)
        setup.next_login = 0
        status, cookie, _ = self.submit(setup, port, "login", username=username, password=password)
        self.assertEqual(status, 303)
        setup.gateway_access.add(cookie.split(";", 1)[0].partition("=")[2])
        self.assertEqual(self.submit(setup, port, "audit-limit", cookie, limit="0")[0], 400)
        self.assertEqual(self.submit(setup, port, "audit-limit", cookie, limit="1")[0], 200)
        self.assertEqual(self.runtime().audit_limit, 1)
        _, _, history = self.request(port, "/history-audit", cookie=cookie)
        self.assertIn("Succeeded", history)
        self.assertNotIn(">Failed<", history)
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT action,details FROM siem_audit ORDER BY id").fetchall(),
                             [("Dashboard Sign-In", "Failed"), ("Dashboard Sign-In", "Succeeded")])

    def test_local_password_reset_preserves_configuration_and_records(self):
        setup = self.runtime()
        setup.save(stage="gateway", username="admin", password=setup.hasher.hash("original-test-password"),
                   audit_limit=2000, gateway=self.args.gateway)
        before = dict(setup.settings)
        self.db.write_bytes(b"database fixture")
        password_prompt = Mock()
        with self.assertRaisesRegex(ValueError, "Username did not match"):
            reset_local_password(self.root, lambda _: "Admin", password_prompt)
        password_prompt.assert_not_called()
        self.assertEqual(self.runtime().settings, before)
        answers = iter(("new-test-password", "different-password"))
        with self.assertRaisesRegex(ValueError, "Passwords did not match"):
            reset_local_password(self.root, lambda _: "admin", lambda _: next(answers))
        self.assertEqual(self.runtime().settings, before)
        reset_local_password(self.root, lambda _: "admin", lambda _: "new-test-password")
        settings = self.runtime().settings
        self.assertTrue(setup.hasher.verify(settings.pop("password"), "new-test-password"))
        self.assertNotEqual(self.runtime().settings["password"], before.pop("password"))
        self.assertEqual(settings, before)
        self.assertEqual(self.db.read_bytes(), b"database fixture")

    def test_legacy_vault_still_opens_after_account_setup(self):
        vault, key = self.root / "old.db", self.root / "old.pem"
        initialize(vault, key)
        setup = self.runtime(vault, key)
        setup.save(stage="done", source="saved", username="admin", password=setup.hasher.hash("dashboard-test-password"))
        setup.activate()
        with setup.history.read_db() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM history_devices").fetchone()[0], 0)

    def test_locked_vault_keeps_sign_in_audit_and_hides_settings(self):
        vault, key = self.root / "sealed.db", self.root / "key.pem"
        initialize(vault, key)
        setup = self.runtime(vault, key)
        password = "dashboard-test-password"
        setup.save(stage="done", source="gateway", username="admin", password=setup.hasher.hash(password),
                   protected={"vault": str(vault), "key": str(key), "key_only": True})
        setup.activate()
        detached = key.rename(self.root / "detached.pem")
        port = self.serve(setup)
        status, cookie, _ = self.submit(setup, port, "login", username="admin", password=password)
        self.assertEqual(status, 303)
        setup.gateway_access.add(cookie.split(";", 1)[0].partition("=")[2])
        _, _, locked = self.request(port, "/history-devices", cookie=cookie)
        self.assertIn("History locked", locked)
        self.assertNotIn('href="/setup"', locked)
        self.assertFalse(self.db.exists())
        self.assertNotIn(b"Dashboard Sign-In", vault.read_bytes())
        detached.rename(key)
        with setup.history.read_db() as db:
            self.assertEqual(db.execute("SELECT action,details FROM siem_audit").fetchall(),
                             [("Dashboard Sign-In", "Succeeded")])
