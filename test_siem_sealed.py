import asyncio
from contextlib import closing
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
import json
from pathlib import Path
import re
import socket
import sqlite3
import sys
import tempfile
from threading import Thread
from time import monotonic, sleep
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import AsyncMock, patch
from urllib.parse import urlencode

import home_siem
import siem_dashboard
import siem_detections
import siem_history
import siem_re550
from siem_sealed import LockedError, UnlockedHistory, Vault, initialize


class SealedTests(TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.folder / "sealed.db"
        self.key_path = self.folder / "usb.pem"
        self.now = datetime.now(timezone.utc) - timedelta(minutes=4)
        self.reader = AsyncMock()
        self.reader.devices.return_value = [
            ("001122334455", "Test laptop", "192.168.1.5", True, ("192.168.1.5",)),
        ]
        self.reader.connections.return_value = [
            ("192.168.1.5", 53200, "203.0.113.25", 443, "TCP", "ESTABLISHED"),
        ]

    def test_locked_collection_and_replay(self):
        initialize(self.path, self.key_path)
        vault = Vault(self.path)
        poller = siem_history.HistoryPoller(None, self.reader, sealed=vault, clock=lambda: self.now)
        usb_removed = self.folder / "removed.pem"
        self.key_path.rename(usb_removed)
        view = UnlockedHistory(vault, self.key_path)
        self.addCleanup(view.close)
        with patch.object(siem_detections, "detect", wraps=siem_detections.detect) as detect:
            asyncio.run(poller.cycle())
            with self.assertRaises(LockedError):
                siem_dashboard.read_page(view, "history-devices", {}, "token")
            self.assertEqual(detect.call_count, 0)
            self.assertEqual(len(vault.previews()), 1)
            self.assertNotIn(b"192.168.1.5", self.path.read_bytes())
            self.assertNotIn(b"Test laptop", self.path.read_bytes())
            usb_removed.rename(self.key_path)
            self.assertIn("Test laptop", siem_dashboard.read_page(view, "history-devices", {}, "token")[1])
            self.assertEqual(detect.call_count, 1)
            view.edit("watch", "ip", "203.0.113.25", True, "ip:203.0.113.25")
            self.key_path.rename(usb_removed)
            self.now += timedelta(minutes=1)
            asyncio.run(poller.cycle())
            with self.assertRaises(LockedError):
                siem_dashboard.read_page(view, "history-alerts", {}, "token")
            self.assertIsNone(view.db)
            self.assertEqual(detect.call_count, 1)
            usb_removed.rename(self.key_path)
            with view.read_db() as db:
                self.assertEqual(db.execute("SELECT id,rule FROM detection_alerts").fetchall(), [(1, "watchlist-hit")])
            view.edit("verdict", "1", "real")
            view.checkpoint(interval=1)
            self.assertEqual(len(vault.previews()), 1)
            view.close()
            with view.read_db() as db:
                self.assertEqual(db.execute("SELECT id,verdict FROM detection_alerts").fetchall(), [(1, "real")])

    def test_seed_import_reads_old_records_and_writes_no_cleartext_to_vault(self):
        source = self.folder / "old.db"
        with closing(sqlite3.connect(source)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            poller = siem_history.HistoryPoller(db, self.reader, clock=lambda: self.now)
            asyncio.run(poller.cycle())
            initialize(self.path, self.key_path, source)
        view = UnlockedHistory(Vault(self.path), self.key_path)
        self.addCleanup(view.close)
        page = siem_dashboard.read_page(view, "history-connections", {}, "token")[1]
        self.assertIn("203.0.113.25", page)
        self.reader.connections.return_value *= 5000
        asyncio.run(siem_history.HistoryPoller(None, self.reader, sealed=view.vault).cycle())
        with view.read_db() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM history_connections").fetchone()[0], 5001)
        self.assertNotIn(b"203.0.113.25", self.path.read_bytes())
        self.assertTrue(source.is_file())

    def test_local_dashboard_switches_between_ciphertext_and_history(self):
        initialize(self.path, self.key_path)
        vault = Vault(self.path)
        view = UnlockedHistory(vault, self.key_path)
        self.addCleanup(view.close)
        asyncio.run(siem_history.HistoryPoller(None, self.reader, sealed=vault).cycle())
        server = self.enterContext(home_siem.dashboard_server(0, sealed=view))
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 5)
        self.addCleanup(server.shutdown)

        def get(route, status=200):
            with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=5)) as client:
                client.request("GET", route)
                response = client.getresponse()
                self.assertEqual(response.status, status)
                self.assertEqual(response.getheader("Cache-Control"), "no-store")
                return response.read().decode()

        self.assertEqual(json.loads(get("/history-lock-state")), {"state": "unlocked"})
        self.assertIn("Test laptop", get("/history-devices"))
        token = re.search(r'name="token" value="([^"]+)"', get("/history-audit"))[1]

        def reverse(ip, token):
            with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=5)) as client:
                client.request("POST", "/reverse-dns", urlencode({"token": token, "ip": ip}),
                               {"Content-Type": "application/x-www-form-urlencoded"})
                response = client.getresponse()
                return response.status, response.read()

        with patch("home_siem.socket.gethostbyaddr", return_value=("dns.example.test.", [], [])) as ptr:
            self.assertEqual(reverse("8.8.8.8", "wrong token")[0], 403)
            self.assertEqual(reverse("192.168.1.5", token)[0], 400)
            ptr.assert_not_called()
            status, body = reverse("8.8.8.8", token)
            self.assertEqual((status, json.loads(body)), (200, {"hostname": "dns.example.test"}))
            ptr.side_effect = socket.herror(11001, "Host not found")
            status, body = reverse("8.8.8.8", token)
            self.assertEqual((status, json.loads(body)), (200, {"hostname": None}))
        self.assertIn('action="/history-timeline" data-update="filter"', get("/history-timeline"))
        with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=5)) as client:
            client.request("GET", "/history-timeline?mac=192.168.1.5", headers={"Accept": "application/json"})
            response = client.getresponse()
            self.assertEqual(response.status, 400)
            self.assertEqual(json.loads(response.read())["message"], "Enter a MAC address, such as 02:00:00:00:00:08.")
        moved_key = self.folder / "unplugged.pem"
        self.key_path.rename(moved_key)
        self.assertEqual(json.loads(get("/history-lock-state")), {"state": "locked"})
        self.assertEqual(reverse("8.8.8.8", token)[0], 423)
        locked = get("/history-devices")
        self.assertIn("History locked", locked)
        self.assertIn('src="/stingvault.png"', locked)
        self.assertNotIn("Ciphertext Preview", locked)
        self.assertNotIn("gAAAA", locked)
        self.assertIn("Saved history is currently unavailable.", locked)
        self.assertIn("Protected by StingVault", locked)
        self.assertIn("stingvault-locked", locked)
        self.assertNotIn("USB", locked)
        self.assertNotIn("Test laptop", locked)
        self.assertNotRegex(locked, r"(?<![\d.])192\.168\.1\.5(?![\d.])")
        self.assertEqual(json.loads(get("/history-connection-preview?id=1", 423)),
                         {"message": "Saved history is currently unavailable."})
        moved_key.rename(self.key_path)
        self.assertIn("Test laptop", get("/history-devices"))

    def test_dashboard_starts_one_poller_after_access_code(self):
        initialize(self.path, self.key_path)
        vault = Vault(self.path)
        moved_key = self.folder / "unplugged.pem"
        self.key_path.rename(moved_key)
        view = UnlockedHistory(vault, self.key_path)
        self.addCleanup(view.close)
        config = SimpleNamespace(gateway="192.168.1.254", interval=60, timeout=1, firewall_timeout=None,
                                 baseline_days=3, spike_factor=3, spike_min=20, once=False)
        poller = siem_history.DashboardPoller(vault, self.folder / "history.lock", config)
        self.addCleanup(poller.close)

        def reader_for_code(host, code):
            if code == "test-valid-code":
                return self.reader
            denied = AsyncMock()
            denied.devices.return_value = self.reader.devices.return_value
            denied.connections.side_effect = siem_history.IncompleteRead("Gateway login failed.")
            return denied

        factory = self.enterContext(patch.object(siem_history, "GatewayReader", side_effect=reader_for_code))
        server = self.enterContext(home_siem.dashboard_server(0, sealed=view, poller=poller))
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 5)
        self.addCleanup(server.shutdown)

        def request(path="/", fields=None):
            with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=5)) as client:
                if fields is None:
                    client.request("GET", path)
                else:
                    client.request("POST", path, urlencode(fields), {"Content-Type": "application/x-www-form-urlencoded"})
                response = client.getresponse()
                return response.status, response.read().decode()

        def await_state(expected):
            deadline = monotonic() + 4
            while monotonic() < deadline:
                if json.loads(request("/history-poll-state")[1])["state"] == expected:
                    return
                sleep(0.02)
            self.fail(f"Polling did not reach {expected}")

        status, page = request("/history-devices")
        self.assertEqual(status, 200)
        self.assertIn('type="password"', page)
        self.assertEqual(vault.previews(), [])
        token = re.search(r'name="token" value="([^"]+)"', page)[1]
        self.assertEqual(request("/history-poller", {"token": "invalid", "access_code": "test-valid-code"})[0], 403)
        self.assertEqual(request("/history-poller", {"token": token, "access_code": "test-bad-code"})[0], 303)
        await_state("error")
        self.assertIn("Could not read protected connections", request()[1])
        self.assertEqual(request("/history-poller", {"token": token, "access_code": "test-valid-code"})[0], 303)
        await_state("running")
        self.assertIn("History locked", request()[1])
        request("/history-poller", {"token": token, "access_code": "test-valid-code"})
        self.assertEqual(factory.call_count, 2)
        self.assertNotIn(b"test-valid-code", self.path.read_bytes())
        self.assertNotIn(b"test-bad-code", self.path.read_bytes())
        moved_key.rename(self.key_path)
        with view.read_db() as db:
            self.assertEqual(db.execute("SELECT status FROM history_reads WHERE feed='connections' ORDER BY poll_id").fetchall(),
                             [("gap",), ("ok",)])
            self.assertEqual(db.execute("SELECT action,details FROM siem_audit ORDER BY id").fetchall(),
                             [("Gateway Sign-In Attempt", "Unverified"), ("Gateway Sign-In Attempt", "Verified")])
        _, activity, _ = siem_dashboard.read_page(view, "history-audit", {}, "token")
        self.assertNotIn("Polling Gap", activity)

    def test_plain_dashboard_command_uses_vault_when_present(self):
        self.path = self.folder / home_siem.DEFAULT_VAULT
        initialize(self.path, self.key_path)
        with patch.object(home_siem, "ROOT", self.folder), patch.object(sys, "argv", ["home_siem.py", "dashboard"]):
            with patch.object(home_siem, "dashboard") as launch:
                home_siem.main()
        setup = launch.call_args.kwargs["setup"]
        self.assertEqual(setup.vault_path, self.path)
        self.assertEqual(setup.key_path, home_siem.DEFAULT_USB_KEY)
        self.assertFalse(setup.settings)

    def test_second_dashboard_cannot_share_port(self):
        with home_siem.dashboard_server(0) as first:
            with self.assertRaises(OSError):
                with home_siem.dashboard_server(first.server_port):
                    self.fail("A second dashboard bound to the same port.")

    def test_operations_views_and_encrypted_audit_replay(self):
        initialize(self.path, self.key_path)
        vault = Vault(self.path)
        view = UnlockedHistory(vault, self.key_path)
        self.addCleanup(view.close)
        view.edit("watch", "ip", "203.0.113.25", True, "ip:203.0.113.25")
        self.reader.firewall.return_value = []
        self.reader.firewall_status.return_value = {"packet_filter_enabled": True}
        self.reader.firewall_advanced.return_value = {"sip_alg": False}
        poller = siem_history.HistoryPoller(None, self.reader, sealed=vault, clock=lambda: self.now, firewall_timeout=1)
        asyncio.run(poller.cycle())
        self.now += timedelta(minutes=1)
        self.reader.firewall_status.return_value = {"packet_filter_enabled": False}
        asyncio.run(poller.cycle())
        with view.read_db() as db:
            alert_id, key, day = db.execute(
                "SELECT id,device,substr(observed_at,1,10) FROM detection_alerts"
            ).fetchone()
        view.edit("verdict", str(alert_id), "real")
        view.edit("workbench", "incident", {"device":key,"day":day,"severity":"High","verdict":"real","notes":"A <private> note"})
        view.edit("workbench", "rule-settings", {"baseline_days":"5","spike_factor":"2.5","spike_min":"30","cooldown_minutes":"10",
                                                "incident_threshold":"1","incident_window_minutes":"30"})
        view.edit("workbench", "trust", {"mac":"00:11:22:33:44:55"})
        exported = view.edit("workbench", "export", {})
        self.assertIn("watchlist-hit", exported)
        self.assertNotIn(b"A <private> note", self.path.read_bytes())
        view.close()
        cases = (
            ("history-incidents", {}, "A &lt;private&gt; note"),
            ("history-timeline", {"mac":["00:11:22:33:44:55"]}, "Related Connections"),
            ("history-sources", {}, "Recent Gaps"),
            ("firewall-configuration", {}, "Firewall Configuration History"),
            ("history-overview", {}, 'data-chart-point='),
            ("history-audit", {}, "Alerts Exported"),
            ("history-rules", {}, 'name="baseline_days" value="5"'),
        )
        for route, query, expected in cases:
            with self.subTest(route=route):
                form, section, _ = siem_dashboard.read_page(view, route, query, "test-token")
                self.assertIn(expected, form + section)
        for route in ("history-alerts", "history-incidents", "history-rules"):
            form, _, _ = siem_dashboard.read_page(view, route, {}, "test-token")
            self.assertIn('aria-label="Alerts views"', form)
            self.assertIn(f'href="/{route}" aria-current="page"', form)
        for route in ("history-devices", "history-timeline", "history-trusted"):
            form, _, _ = siem_dashboard.read_page(view, route, {}, "test-token")
            self.assertIn('aria-label="Device views"', form)
            self.assertIn(f'href="/{route}" aria-current="page"', form)
        _, rules, _ = siem_dashboard.read_page(view, "history-rules", {}, "test-token")
        self.assertIn('data-dialog="rule-settings-help"', rules)
        _, trusted, _ = siem_dashboard.read_page(view, "history-trusted", {}, "test-token")
        self.assertIn('Test laptop</td><td class="wrap-cell">192.168.1.5</td>', trusted)
        _, sources, _ = siem_dashboard.read_page(view, "history-sources", {}, "test-token")
        self.assertIn('feed-status feed-healthy', sources)
        self.reader.devices.side_effect = siem_history.IncompleteRead("Test gap.")
        self.now += timedelta(minutes=1)
        asyncio.run(poller.cycle())
        _, trusted, _ = siem_dashboard.read_page(view, "history-trusted", {}, "test-token")
        self.assertIn("192.168.1.5 (Last known)", trusted)
        _, sources, _ = siem_dashboard.read_page(view, "history-sources", {}, "test-token")
        self.assertIn('feed-status feed-gap', sources)
        with view.read_db() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM siem_audit").fetchone()[0], 6)

    def test_manual_incident_and_device_comments_replay(self):
        initialize(self.path, self.key_path)
        vault = Vault(self.path)
        view = UnlockedHistory(vault, self.key_path)
        self.addCleanup(view.close)
        self.reader.devices.return_value.append(
            ("001122334466", "Test phone", "192.168.1.6", True, ("192.168.1.6",)))
        self.reader.connections.return_value.append(
            ("192.168.1.6", 53200, "203.0.113.26", 443, "TCP", "ESTABLISHED"))
        for ip in ("203.0.113.25", "203.0.113.26"):
            view.edit("watch", "ip", ip, True, "ip:" + ip)
        asyncio.run(siem_history.HistoryPoller(None, self.reader, sealed=vault,
                                              clock=lambda: self.now).cycle())
        with view.read_db() as db:
            ids = [str(row[0]) for row in db.execute("SELECT id FROM detection_alerts ORDER BY id")]
            self.assertEqual(len(ids), 2)
            connection_id = str(db.execute("SELECT id FROM history_connections WHERE source_ip='192.168.1.5'").fetchone()[0])
        view.edit("workbench", "create-incident", {"title": "Two devices", "alert_ids": ids})
        view.edit("workbench", "device-comment", {"mac": "00:11:22:33:44:55", "comment": "Dad <laptop>"})
        view.edit("workbench", "incident", {"device": "manual", "day": "1", "severity": "Critical",
                                           "verdict": "real", "notes": "Joint review"})
        self.assertNotIn(b"Dad <laptop>", self.path.read_bytes())
        view.close()
        vault.append_audit("Gateway Access Unverified", "The first protected connection read failed.")
        _, incident, _ = siem_dashboard.read_page(view, "history-incidents", {}, "token")
        for value in ("Two devices", "192.168.1.5", "192.168.1.6", "Dad &lt;laptop&gt;",
                      "00:11:22:33:44:55", "00:11:22:33:44:66", "Added ", "Joint review", "Critical"):
            self.assertIn(value, incident)
        _, audit, _ = siem_dashboard.read_page(view, "history-audit", {}, "token")
        for value in ("Manual Incident Created", "#1 · Two devices · 2 linked alerts", "Incident Reviewed", "Device Comment Updated",
                      "Gateway Sign-In Attempt", "Unverified"):
            self.assertIn(value, audit)
        self.assertNotIn("The first protected connection read failed.", audit)
        view.edit("workbench", "edit-incident", {"incident_id": "1", "title": "One device", "alert_ids": ids[:1]})
        _, updated, _ = siem_dashboard.read_page(view, "history-incidents", {}, "token")
        self.assertIn("One device", updated)
        self.assertIn("Joint review", updated)
        self.assertNotIn(f'id="manual-1-evidence-{ids[1]}"', updated)
        with view.read_db() as db:
            details, = db.execute("SELECT details FROM siem_audit WHERE action='Manual Incident Edited'").fetchone()
            self.assertIn('"Two devices" → "One device"', details)
        view.edit("workbench", "edit-incident", {"incident_id": "1", "title": "Two again", "alert_ids": ids})
        view.close()
        _, updated, _ = siem_dashboard.read_page(view, "history-incidents", {}, "token")
        self.assertIn(f'id="manual-1-evidence-{ids[1]}"', updated)
        with self.assertRaisesRegex(ValueError, "Confirm"):
            view.edit("workbench", "delete-incident", {"incident_id": "1"})
        view.edit("workbench", "delete-incident", {"incident_id": "1", "confirmed": "yes"})
        with view.read_db() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM siem_manual_incidents").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT count(*) FROM siem_incident_reviews WHERE device='manual'").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT count(*) FROM detection_alerts").fetchone()[0], 2)
        self.assertIn("Dad &lt;laptop&gt;", siem_dashboard.connection_preview(view, {"id": [connection_id]}))
        with view.read_db() as db:
            observed = self.now.isoformat()
            earlier = (self.now - timedelta(minutes=10)).isoformat()
            db.executemany("""INSERT INTO firewall_events(event_key,occurrence,entry_number,router_timestamp,
                event_at,collected_at,source_ip,destination_ip,protocol,reason)
                VALUES (?,1,1,?,?,?,'192.168.1.5','203.0.113.25','TCP','Test')""",
                           [(label, event_at, event_at, observed) for label, event_at in
                            (("current", observed), ("earlier", earlier))])
            _, firewall = siem_dashboard.firewall_view(db, {}, 1)
            self.assertEqual(firewall.count("Dad &lt;laptop&gt;"), 1)
        view.edit("workbench", "device-comment", {"mac": "001122334455", "comment": ""})
        self.assertNotIn("Dad &lt;laptop&gt;", siem_dashboard.connection_preview(view, {"id": [connection_id]}))

    def test_incident_threshold_groups_same_device_across_midnight(self):
        import siem_workbench
        with closing(sqlite3.connect(":memory:")) as db:
            siem_history.init_history(db)
            start = datetime(2026, 1, 1, 23, 40, tzinfo=timezone.utc)
            rows = [(1, 0, "001122334455"), (2, 10, "aabbccddeeff"), (3, 20, "001122334455"),
                    (4, 30, "001122334455"), (5, 70, "001122334455"), (6, 71, "001122334455"),
                    (7, 72, "001122334455")]
            db.executemany("""INSERT INTO detection_alerts(id,observed_at,rule,device,subject,evidence,closed_at)
                VALUES (?,?,'watchlist-hit',?,?,'{}',?)""",
                ((i, (start+timedelta(minutes=minute)).isoformat(), mac, mac, start.isoformat())
                 for i, minute, mac in rows))
            threshold, minutes, groups = siem_workbench.incident_groups(db)
            self.assertEqual((threshold,minutes), (3,30))
            self.assertEqual([[row[0] for row in events] for _, events in groups], [[5,6,7],[1,3,4]])
            siem_workbench.revise(db,"incident",{"device":"001122334455","day":"alert:1","severity":"High",
                                  "verdict":"real","notes":"Across midnight"},start.isoformat())
            db.execute("INSERT INTO detection_settings VALUES ('incident_window_minutes','5')")
            _, _, groups = siem_workbench.incident_groups(db)
            self.assertEqual([[row[0] for row in events] for _, events in groups], [[5,6,7]])
            self.assertEqual(db.execute("SELECT notes FROM siem_incident_reviews").fetchone()[0], "Across midnight")

    def test_trust_online_baseline_and_alert_on_offline_device_return(self):
        initialize(self.path, self.key_path)
        vault = Vault(self.path)
        view = UnlockedHistory(vault, self.key_path)
        self.addCleanup(view.close)
        initial = tuple(self.reader.devices.return_value[0])
        returning = ("aabbccddeeff", "Known offline device", "192.168.1.8")
        old_reads = {
            "devices": (self.now.isoformat(), [initial, (*returning, False)], None),
            "connections": (self.now.isoformat(), self.reader.connections.return_value, None),
        }
        cutoff = (self.now - timedelta(days=30)).isoformat()
        # Existing encrypted snapshots must replay with their original behavior.
        with vault.connect() as db, db:
            vault.write(db, b"J" + json.dumps(["snapshot", [self.now.isoformat(), old_reads, [3, 3, 20], cutoff]]).encode())
        view.edit("workbench", "trust", {"mac": returning[0]})
        poller = siem_history.HistoryPoller(None, self.reader, sealed=vault, clock=lambda: self.now)

        def poll(online):
            self.now += timedelta(minutes=1)
            self.reader.devices.return_value = [initial, (*returning, online)]
            asyncio.run(poller.cycle())

        poll(False)
        with view.read_db() as db:
            self.assertEqual(db.execute("SELECT mac FROM approved_devices").fetchall(), [(initial[0],)])
            self.assertEqual(db.execute("SELECT count(*) FROM history_devices WHERE mac=?", (returning[0],)).fetchone()[0], 2)
            self.assertEqual(db.execute("SELECT count(*) FROM detection_alerts").fetchone()[0], 0)
        poll(True)
        poll(True)
        self.reader.connections.side_effect = siem_history.IncompleteRead("Test gap")
        poll(False)
        with view.read_db() as db:
            self.assertEqual(db.execute("SELECT subject,closed_at FROM detection_alerts").fetchall(), [(returning[0], None)])
        self.reader.connections.side_effect = None
        self.now += timedelta(minutes=2)
        poll(False)
        poll(True)
        view.close()
        with view.read_db() as db:
            rows = db.execute("SELECT subject,closed_at,evidence FROM detection_alerts ORDER BY id").fetchall()
            self.assertEqual([row[0] for row in rows], [returning[0], returning[0]])
            self.assertIsNotNone(rows[0][1])
            self.assertIsNone(rows[1][1])
            self.assertEqual(json.loads(rows[1][2])["basis"], "untrusted-join")

    def test_re550_clients_are_separate_and_encrypted(self):
        initialize(self.path, self.key_path)
        vault = Vault(self.path)
        view = UnlockedHistory(vault, self.key_path)
        self.addCleanup(view.close)
        asyncio.run(siem_history.HistoryPoller(None, self.reader, sealed=vault).cycle())
        rows = siem_re550.parse_clients([["02-00-00-00-00-F0", "Extender fixture", "192.168.1.5"]])
        self.assertIsNone(siem_re550.parse_clients([["invalid", "Broken", "192.168.1.5"]]))
        collector = siem_re550.Collector(vault, None)
        collector.record(rows)
        tools, page, _ = siem_dashboard.read_page(view, "history-re550", {}, "token", can_connect_re550=True)
        self.assertIn("Connect RE550", tools)
        self.assertIn("02:00:00:00:00:F0", page)
        self.assertIn("Extender fixture", page)
        for query in ({}, {"mac":["02:00:00:00:00:F0"]}, {"ip":["192.168.1.5"]}):
            _, history, _ = siem_dashboard.read_page(view, "history-devices", query, "token")
            self.assertIn("Device Observations", history)
            self.assertIn("TP-Link RE550", history)
            self.assertIn("02:00:00:00:00:F0", history)
        _, timeline, _ = siem_dashboard.read_page(view, "history-timeline", {"mac":["02:00:00:00:00:F0"]}, "token")
        self.assertIn("TP-Link RE550 Observations", timeline)
        self.reader.connections.return_value = [
            ("192.168.1.5", 51123, "203.0.113.25", 443, "TCP", "ESTABLISHED"),
            ("192.168.1.6", 54432, "203.0.113.30", 443, "TCP", "ESTABLISHED"),
        ]
        collector.record(siem_re550.parse_clients(rows=[["02-00-00-00-00-F0", "Extender fixture", "192.168.1.5"],
                                                       ["A0-B1-C2-D3-E4-F5", "No BGW320 entry", "192.168.1.6"]]))
        asyncio.run(siem_history.HistoryPoller(None,self.reader,sealed=vault).cycle())
        _, connections, _ = siem_dashboard.read_page(view, "history-connections", {"mac":["02:00:00:00:00:F0"]}, "token")
        self.assertIn("51123", connections)
        self.assertNotIn("54432", connections)
        _, history, _ = siem_dashboard.read_page(view, "history-devices", {}, "token")
        self.assertNotIn("Traffic Sources Missing from Device List", history)
        collector.record(None)
        self.assertIn("Client list unavailable", siem_dashboard.read_page(view, "history-re550", {}, "token")[1])
        self.assertNotIn(b"Extender fixture", self.path.read_bytes())
        with view.read_db() as db:
            self.assertEqual(db.execute("SELECT DISTINCT mac FROM history_devices").fetchall(), [("001122334455",)])
