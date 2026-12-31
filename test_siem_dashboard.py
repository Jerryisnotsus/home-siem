import asyncio
from contextlib import closing
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
import json
from pathlib import Path
import re
import sqlite3
import tempfile
from threading import Thread
import unittest
from unittest.mock import AsyncMock, patch
from urllib.parse import urlencode

import home_siem
import siem_detections
from siem_history import HistoryPoller, connection_rows, device_rows
from test_siem_history import DEVICES, NAT


class DashboardTests(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(folder) / "test history.db"
        self.enterContext(patch.object(home_siem, "DB", self.path))
        self.db = self.enterContext(closing(sqlite3.connect(self.path)))
        self.assertEqual(self.db.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
        self.reader = AsyncMock()
        self.reader.devices.return_value = device_rows(DEVICES)
        self.reader.connections.return_value = connection_rows(NAT)
        self.now = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=4)
        self.poller = HistoryPoller(self.db, self.reader, clock=lambda: self.now)
        self.server = self.enterContext(home_siem.dashboard_server(0, dashboard_admin=False))
        worker = Thread(target=self.server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 5)
        self.addCleanup(self.server.shutdown)

    def request(self, path, data=None, **headers):
        with closing(HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)) as client:
            if data is None:
                client.request("GET", path, headers=headers)
            else:
                client.request("POST", path, urlencode(data), headers={
                    "Content-Type": "application/x-www-form-urlencoded", **headers})
            response = client.getresponse()
            return response.status, response.read().decode("utf-8"), response.getheader("Location")

    def get(self, path, **query):
        status, page, _ = self.request(path + ("?" + urlencode(query) if query else ""))
        self.assertEqual(status, 200, page)
        return page

    def cycle(self):
        asyncio.run(self.poller.cycle())
        self.now += timedelta(minutes=1)

    def test_invalid_search_returns_message_for_notification(self):
        self.cycle()
        cases = (
            ("/history-connections", {"port": "wrong"}, "Enter a port from 0 to 65535."),
            ("/history-devices", {"ip": "<invalid>"}, "Enter an IPv4 or IPv6 address without an interface zone."),
            ("/history-alerts", {"mac": "192.168.1.5"}, "Enter a MAC Address for the MAC filter."),
            ("/firewall", {"ip": "02:00:00:00:00:08"}, "Enter an IPv4 or IPv6 address."),
            ("/history-alerts", {"watch": "<invalid>"}, "Enter one IPv4 address, IPv6 address, or MAC address."),
        )
        for route, query, message in cases:
            with self.subTest(route=route, query=query):
                status, body, _ = self.request(route + "?" + urlencode(query), Accept="application/json")
                self.assertEqual(status, 400)
                self.assertEqual(json.loads(body), {"message": message})
        page = self.get("/history-connections", port=443)
        self.assertIn('action="/history-connections" method="get" data-update="filter"', page)
        self.assertIn('name="port" value="443"', page)

    def test_connection_filters_use_same_poll_and_ignore_ambiguous_or_old_claims(self):
        first = self.now
        self.cycle()
        mac, other = "001122334455", "112233445566"
        self.reader.devices.return_value = [(mac, "Moved", "192.168.1.6", True, ["2001:db8::5"]),
                                           (other, "New owner", "192.168.1.5", True)]
        self.reader.connections.return_value += [
            ("2001:db8::5", 51234, "2001:db8::100", 53, "UDP", None)]
        self.cycle()
        self.reader.devices.return_value += [("223344556677", "Conflict", "192.168.1.6", True)]
        self.reader.connections.return_value = [
            ("192.168.1.6", 52222, "203.0.113.9", 443, "TCP", "ESTABLISHED")]
        self.cycle()

        route = "/history-connections"
        page = self.get(route, mac="00:11:22:33:44:55", port=443, protocol="TcP",
                        ip="192.168.1.5", to=(first + timedelta(minutes=1)).isoformat())
        self.assertEqual(page.count("<td class=\"wrap-cell\">203.0.113.1</td>"), 1)
        self.assertNotIn("51234</td>", page)
        page = self.get(route, mac=mac)
        self.assertEqual(page.count("<td class=\"wrap-cell\">203.0.113.1</td>"), 1)
        self.assertIn("2001:db8::100</td>", page)
        self.assertNotIn("203.0.113.9</td>", page)
        self.assertIn("203.0.113.1</td>", self.get(route, mac=other))
        self.assertIn("51234</td>", self.get(route, ip="2001:0db8::5", port=53, protocol="udp"))
        self.assertEqual(self.request(route + "?port=65536")[0], 400)
        devices = self.get("/history-devices", mac=mac)
        self.assertIn("<small>IPv6</small><span>2001:db8::5</span>", devices)
        self.assertIn(">00:11:22:33:44:55</td>", devices)
        earlier = self.get("/history-devices", mac=mac, to=(first + timedelta(minutes=1)).isoformat())
        self.assertIn("&lt;script&gt;</td>", earlier)
        self.assertNotIn("<script></td>", earlier)

    def test_reads_during_uncommitted_poll_and_reports_gap(self):
        page = self.get("/history-devices")
        self.assertIn("DevicePull</strong> Waiting for first pull", page)
        self.assertIn("ConnectionPull</strong> Waiting for first pull", page)
        self.cycle()
        saved_detect = siem_detections.detect
        self.reader.connections.return_value = [
            ("192.168.1.5", 52222, "203.0.113.99", 443, "TCP", "ESTABLISHED")]

        def inspect_during_write(db, *args, **kwargs):
            self.assertTrue(db.in_transaction)
            page = self.get("/history-connections")
            self.assertIn("203.0.113.1</td>", page)
            self.assertNotIn("203.0.113.99</td>", page)
            saved_detect(db, *args, **kwargs)

        with patch.object(siem_detections, "detect", side_effect=inspect_during_write) as detect:
            self.cycle()
            detect.assert_called_once()
        self.assertIn("203.0.113.99</td>", self.get("/history-connections"))
        complete = self.now - timedelta(minutes=1)
        self.reader.connections.side_effect = TimeoutError
        self.cycle()
        page = self.get("/history-devices")
        stamp = complete.astimezone().replace(tzinfo=None).isoformat(sep=" ", timespec="milliseconds")
        sidebar = page.split("<aside>", 1)[1].split("</aside>", 1)[0]
        self.assertIn('id="gateway-pulls"', sidebar)
        self.assertIn(f'Last complete snapshot <time data-pull-age datetime="{complete.isoformat()}" title="{stamp}">', sidebar)
        self.assertIn("Gap · TimeoutError", sidebar)
        self.assertIn(f'ConnectionPull</strong> <time data-pull-age datetime="{complete.isoformat()}"', sidebar)
        self.assertIn(f'DevicePull</strong> <time data-pull-age datetime="{(complete + timedelta(minutes=1)).isoformat()}"', sidebar)
        self.assertRegex(sidebar, r"last \d+ (second|minute|hour)s? ago")
        self.assertNotIn('data-panel="Gateway snapshot status"', page)
        self.assertNotIn(">Offline</td>", page)

    def test_jump_to_filtered_connection_page(self):
        self.enterContext(patch("siem_dashboard.PAGE_SIZE", 10))
        self.reader.connections.return_value = [
            ("192.168.1.5", 50000 + i, "203.0.113.1", 443, "TCP", "ESTABLISHED")
            for i in range(162)
        ] + [("192.168.1.5", 49999 - i, "203.0.113.7", 53, "UDP", None) for i in range(10)]
        self.cycle()
        route = "/history-connections"
        page = self.get(route, protocol="TCP")
        self.assertIn('action="/history-connections#result-pages"', page)
        self.assertIn('type="hidden" name="protocol" value="TCP"', page)
        self.assertIn('href="/history-connections?protocol=TCP&amp;page=2#result-pages"', page)
        self.assertIn('href="/history-connections?protocol=TCP&amp;page=17#result-pages"', page)
        self.assertIn('<summary class="refresh" aria-label="Jump to page">…</summary>', page)
        self.assertIn('min="1" max="17" required', page)
        pagers = {14: ["12", "13", "14", "15", "16", "…", "17"],
                  10: ["8", "9", "10", "11", "12", "…", "17"],
                  17: ["15", "16", "17", "…"]}
        for number, expected in pagers.items():
            page = self.get(route, protocol="TCP", page=number)
            pagination = page.split('id="result-pages"', 1)[1].split("</nav>", 1)[0]
            self.assertEqual(re.findall(r'>(\d+|…)</(?:a|span|summary)>', pagination), expected)
        page = self.get(route, protocol="TCP", page=17)
        self.assertIn('aria-current="page">17</span>', page)
        self.assertIn(">50000</td>", page)
        self.assertNotIn(">50020</td>", page)
        self.assertNotIn(">49999</td>", page)
        self.assertIn('aria-current="page">17</span>', self.get(route, protocol="TCP", page=999))
        self.assertNotIn('id="result-pages"', self.get(route, protocol="UDP"))

    def test_review_is_local_and_persists_verdict(self):
        self.db.execute("INSERT INTO detection_watchlist VALUES ('203.0.113.1')")
        self.db.commit()
        self.cycle()
        with self.db:
            siem_detections.add_alert(self.db, self.now.isoformat(), "test", "subject",
                                      "<img src=x>", {"name": "<script>"})
        page = self.get("/")
        self.assertIn("<h1>Alerts</h1>", page)
        self.assertIn("Watchlist Hit", page)
        self.assertIn('class="verdict-badge verdict-unreviewed">Unreviewed', page)
        self.assertIn("&lt;img src=x&gt;", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertIn("<dt>Matching Connections</dt><dd>1</dd>", page)
        self.assertIn('aria-haspopup="dialog" data-dialog="evidence-1"', page)
        self.assertIn('<dialog class="alert-evidence" id="evidence-1"', page)
        self.assertIn("<dt>Time Observed</dt>", page)
        self.assertIn("<dt>What Happened</dt>", page)
        self.assertIn("<dt>From IP</dt><dd>192.168.1.5</dd><dt>Source Port</dt><dd>51111</dd>", page)
        self.assertIn("<dt>To IP</dt><dd>203.0.113.1</dd><dt>Destination Port</dt><dd>443</dd>", page)
        self.assertIn("Sample Connections", page)
        self.assertNotIn("<pre>", page)
        self.assertNotIn("<img src=x>", page)
        token = re.search(r'name="token" value="([^"]+)"', page)[1]
        form = {"token": token, "alert_id": "1", "verdict": "real"}
        self.assertEqual(self.request("/history-alerts", Host="outside.invalid")[0], 403)
        self.assertEqual(self.request("/history-verdict", {**form, "token": "wrong"})[0], 403)
        self.assertEqual(self.request("/history-verdict", {**form, "verdict": "other"})[0], 400)
        self.assertEqual(self.request("/history-verdict", {**form, "alert_id": "99"})[0], 404)
        self.assertEqual(self.request("/manage", {})[0], 403)
        status, _, location = self.request("/history-verdict", form)
        self.assertEqual(status, 303)
        self.assertIn('<p class="action-toast" role="status">Alert #1 marked Real.</p>',
                      self.get(location.split("#", 1)[0]))
        self.assertIn('class="verdict-badge verdict-real">Real', self.get("/history-alerts", verdict="real"))
        self.assertNotIn("Watchlist Hit", self.get("/history-alerts", verdict="unreviewed"))
        self.assertEqual(self.request("/history-verdict", {**form, "verdict": "false-alarm"})[0], 303)
        self.assertIn('class="verdict-badge verdict-false-alarm">False Alarm', self.get("/history-alerts", verdict="false-alarm"))
        verdict, reviewed, closed = self.db.execute(
            "SELECT verdict,reviewed_at,closed_at FROM detection_alerts WHERE id=1").fetchone()
        self.assertEqual(verdict, "false-alarm")
        self.assertTrue(reviewed)
        self.assertIsNone(closed)
        self.assertIn("<h1>Overview</h1>", self.get("/overview"))

    def test_device_status_local_milliseconds_and_connection_state_sort(self):
        self.now = self.now.replace(microsecond=123456)
        self.reader.devices.return_value += [("112233445566", "Asleep", "192.168.1.6", False)]
        self.reader.connections.return_value = [
            ("192.168.1.5", 50000, "203.0.113.1", 443, "TCP", "ESTABLISHED")]
        self.cycle()
        self.reader.connections.return_value = [
            ("192.168.1.5", 50001, "203.0.113.2", 443, "TCP", "SYN_SENT"),
            ("192.168.1.5", 50003, "203.0.113.4", 443, "TCP", "TIME_WAIT"),
            ("192.168.1.5", 50004, "203.0.113.5", 443, "TCP", "CLOSE"),
            ("192.168.1.5", 50002, "203.0.113.3", 53, "UDP", "---")]
        self.cycle()
        page = self.get("/history-devices", status="offline")
        self.assertIn(">Asleep</td>", page)
        self.assertNotIn("&lt;script&gt;</td>", page)
        observed = (self.now - timedelta(minutes=1)).astimezone().replace(tzinfo=None)
        self.assertIn(observed.isoformat(sep=" ", timespec="milliseconds") + "</td>", page)
        page = self.get("/history-devices", status="online",
                        **{"from": observed.isoformat(timespec="milliseconds")})
        self.assertIn("&lt;script&gt;</td>", page)
        self.assertNotIn(">Asleep</td>", page)
        self.assertEqual(page.count("&lt;script&gt;</td>"), 1)
        page = self.get("/history-devices")
        self.assertLess(page.rindex(">Online</td>"), page.index(">Offline</td>"))
        page = self.get("/history-connections")
        states = ("ESTABLISHED", "SYN_SENT", "TIME_WAIT", "CLOSE", "---")
        positions = [page.index(f">{state}</td>") for state in states]
        self.assertEqual(positions, sorted(positions))

    def test_watchlist_add_follow_and_remove_on_alerts(self):
        self.reader.devices.return_value = [
            ("020000000008", "Phone", "192.168.1.5", True, ["2001:db8::5", "fe80::5"])]
        self.cycle()
        page = self.get("/")
        self.assertIn("No watches yet.", page)
        preview = self.get("/history-watch-preview", action="add", target="192.168.1.5")
        self.assertIn("<dd>Phone</dd>", preview)
        self.assertIn("<h3>Recent Connections</h3>", preview)
        self.assertNotIn("Are you sure", preview)
        self.assertIn("<dd>51111</dd>", preview)
        self.assertIn('name="expected" value="mac:020000000008"', preview)
        self.assertEqual(self.db.execute("SELECT count(*) FROM detection_watchlist_mac").fetchone(), (0,))
        token = re.search(r'name="token" value="([^"]+)"', preview)[1]
        route = "/history-watch"
        local = {"token": token, "target": "192.168.1.5", "action": "add", "expected": "mac:020000000008"}
        self.assertEqual(self.request(route, {**local, "token": "wrong"})[0], 403)
        status, _, location = self.request(route, local)
        self.assertEqual(status, 303)
        page = self.get(location.split("#", 1)[0])
        self.assertIn('<p class="action-toast" role="status">Watching MAC 02:00:00:00:00:08.</p>', page)
        self.assertNotIn("action-toast", page.split('<div id="snapshot">', 1)[1].split("</main>", 1)[0])
        self.assertEqual(self.request(route, {**local, "target": "203.0.113.99", "expected": "ip:203.0.113.99"})[0], 303)
        self.assertEqual(self.request("/history-watch-preview?action=add&target=192.168.1.7")[0], 400)
        self.assertEqual(self.request("/history-watch-preview?action=add&target=2001%3Adb8%3A%3A1")[0], 400)
        page = self.get("/history-alerts")
        self.assertIn(">02:00:00:00:00:08</td>", page)
        self.assertIn('href="/history-alerts?mac=02%3A00%3A00%3A00%3A00%3A08"', page)
        watch_table = page.split('data-panel="Watchlist"', 1)[1]
        mac_row = next(item for item in watch_table.split('</tr>') if "02:00:00:00:00:08" in item)
        visible = mac_row.split("<dialog", 1)[0]
        self.assertNotIn("fe80::5", visible)
        self.assertIn(">192.168.1.5</td>", visible)
        self.assertLess(visible.index(">Preview</button>"), visible.index(">Remove</button>"))
        self.assertIn("<small>IPv4</small><span>192.168.1.5</span>", page)
        self.assertIn("<small>IPv6 link-local</small><span>fe80::5</span>", page)
        self.assertIn("<small>IPv4</small><span>203.0.113.99</span>", page)
        self.assertNotIn(">192.168.1.7</td>", page)
        self.assertNotIn(">2001:db8::1</td>", page)
        self.reader.devices.return_value = [("020000000008", "Phone", "192.168.1.5", False)]
        self.cycle()
        page = self.get("/")
        self.assertIn(">192.168.1.5 (Last known)</td>", page)
        self.assertIn("<h3>Last Known IPs</h3>", page)
        self.assertEqual(self.db.execute("SELECT ips FROM detection_watch_resolution WHERE mac='020000000008'").fetchone(), ("[]",))
        self.reader.devices.return_value = [("020000000008", "Moved", "192.168.1.6", True),
                                            ("112233445566", "New owner", "192.168.1.5", True)]
        self.cycle()
        page = self.get("/")
        self.assertIn(">192.168.1.6</td>", page)
        self.assertNotIn(">192.168.1.5 (Last known)</td>", page)
        self.assertEqual(self.request(route, local, Accept="application/json")[0], 200)
        self.assertIsNone(self.db.execute("SELECT 1 FROM detection_watchlist_mac WHERE mac='112233445566'").fetchone())
        for target, expected in (("02:00:00:00:00:08", "mac:020000000008"), ("203.0.113.99", "ip:203.0.113.99")):
            preview = self.get("/history-watch-preview", action="remove", target=target)
            self.assertIn("Are you sure you want to remove this watch?", preview)
            self.assertIn(f'name="expected" value="{expected}"', preview)
            self.assertEqual(self.request(route, {**local, "target": target, "action": "remove", "expected": expected})[0], 303)
        self.assertIn("No watches yet.", self.get("/history-alerts"))

    def test_alert_history_filters_by_watched_target(self):
        with self.db:
            add = siem_detections.add_alert
            stamp = self.now.isoformat()
            add(self.db, stamp, "new-device", "020000000008", "020000000008", {"name": "Matched device"})
            add(self.db, stamp, "watchlist-hit", "203.0.113.7", "001122334455, 020000000008",
                {"name": "Matched via external watch"})
            add(self.db, stamp, "watchlist-hit", "mac:020000000008", "020000000008", {"name": "Matched MAC watch"})
            add(self.db, stamp, "new-device", "118899aabbcc", "118899aabbcc", {"name": "Unrelated device"})
        page = self.get("/history-alerts", mac="02-00-00-00-00-08")
        self.assertIn('name="mac" value="02:00:00:00:00:08"', page)
        self.assertIn('<p class="action-toast" role="status">Showing detections for 02:00:00:00:00:08</p>', page)
        self.assertIn('href="/history-alerts">Clear All Filters</a>', page)
        reviewed = self.get("/history-alerts", mac="02:00:00:00:00:08", verdict="real")
        self.assertIn('href="/history-alerts">Clear All Filters</a>', reviewed)
        for name in ("Matched device", "Matched via external watch", "Matched MAC watch"):
            self.assertIn(name, page)
        self.assertNotIn("Unrelated device", page)
        fixed = self.get("/history-alerts", target="203.0.113.7")
        self.assertIn("Matched via external watch", fixed)
        self.assertNotIn("Matched MAC watch", fixed)
        self.assertIn('href="/history-alerts">Clear All Filters</a>', fixed)
        self.assertEqual(self.request("/history-alerts?mac=192.168.1.5")[0], 400)

    def test_device_preview_prefers_ipv4_and_links_to_mac_history(self):
        self.reader.devices.return_value = [
            ("020000000008", "Phone", "2001:db8::5", True, ["192.168.1.5", "fe80::5"])]
        self.cycle()
        page = self.get("/history-devices", mac="02:00:00:00:00:08")
        row = page.split("<dialog", 1)[0]
        self.assertIn(">192.168.1.5</td>", row)
        self.assertNotIn("2001:db8::5", row)
        self.assertIn("<small>IPv6</small><span>2001:db8::5</span>", page)
        self.assertIn("<small>IPv6 link-local</small><span>fe80::5</span>", page)
        self.assertIn('href="/history-alerts?mac=02%3A00%3A00%3A00%3A00%3A08"', page)

    def test_device_history_filters_only_the_latest_row_per_mac(self):
        self.cycle()
        cutoff = self.now.isoformat()
        self.reader.devices.return_value = [
            ("001122334455", "Moved", "192.168.1.6", False, ["2001:db8::6"]),
            ("020000000008", "New owner", "192.168.1.5", True)]
        self.cycle()
        route = "/history-devices"
        page = self.get(route)
        self.assertEqual(page.count(">00:11:22:33:44:55</td>"), 1)
        self.assertNotIn("&lt;script&gt;</td>", page)
        page = self.get(route, ip="192.168.1.5")
        self.assertIn(">New owner</td>", page)
        self.assertIn(">Moved</td>", page)
        self.assertNotIn('name="from"', page)
        self.assertNotIn('name="to"', page)
        self.assertIn("data-address-search", page)
        self.assertIn("<dt>First Observed</dt>", page)
        self.assertIn("<dt>Last Observed</dt>", page)
        self.assertIn(">Moved</td>", self.get(route, ip="2001:0db8::6", status="offline"))
        self.assertNotIn(">Moved</td>", self.get(route, ip="2001:db8::6", status="online"))
        self.assertIn("&lt;script&gt;</td>", self.get(route, ip="192.168.1.5", to=cutoff))

    def test_historical_ip_finds_watch_alert_and_new_connection(self):
        self.cycle()
        with self.db:
            self.db.execute("INSERT INTO detection_watchlist_mac VALUES ('001122334455')")
            siem_detections.add_alert(self.db, self.now.isoformat(), "new-device", "001122334455",
                                      "001122334455", {"name": "History phone", "poll_id": 1})
        self.reader.devices.return_value = [("001122334455", "Moved", "192.168.1.6", True)]
        self.reader.connections.return_value = [("192.168.1.6", 52222, "203.0.113.9", 443, "TCP", "ESTABLISHED")]
        self.cycle()
        page = self.get("/history-alerts", ip="192.168.1.5", watch="192.168.1.5")
        self.assertIn("History phone", page)
        self.assertIn(">192.168.1.6</td>", page)
        self.assertIn('data-history-ip="192.168.1.5"', page)
        evidence = page.split('id="evidence-1"', 1)[1].split("</dialog>", 1)[0]
        self.assertIn("<h3>IPs in This Alert</h3>", evidence)
        self.assertIn("<span>192.168.1.5</span>", evidence)
        self.assertIn("<h3>Current IPs</h3>", evidence)
        self.assertIn("<span>192.168.1.6</span>", evidence)
        self.assertNotIn("IP History", evidence)
        self.assertIn("No matching watches.", self.get("/history-alerts", watch="10.23.45.67"))
        self.assertIn(">203.0.113.9</td>", self.get("/history-connections", ip="192.168.1.5"))

    def test_connection_preview_uses_saved_row_and_same_poll_device(self):
        self.cycle()
        self.cycle()
        self.reader.devices.return_value = [("020000000008", "Later owner", "192.168.1.5", True)]
        self.cycle()
        page = self.get("/history-connection-preview", id=2)
        self.assertIn("<h2 id=\"connection-preview-title\">Connection Details</h2>", page)
        self.assertIn("<dt>Port</dt><dd>51111</dd>", page)
        self.assertIn("<dt>Port</dt><dd>443</dd>", page)
        self.assertIn("<dd>ESTABLISHED</dd>", page)
        self.assertIn("<dt>Device Name</dt><dd>&lt;script&gt;</dd>", page)
        self.assertIn("<dt>MAC Address</dt><dd>00:11:22:33:44:55</dd>", page)
        self.assertIn("<dt>Polls With This Pair</dt><dd>2</dd>", page)
        self.assertNotIn("Later owner", page)
        self.assertEqual(self.request("/history-connection-preview?id=999")[0], 404)

    def test_device_history_finds_unlisted_local_connection_source_by_ip(self):
        self.reader.connections.return_value += [
            ("192.168.1.97", 50123, "203.0.113.9", 443, "TCP", "ESTABLISHED"),
            ("192.168.1.97", 50124, "203.0.113.9", 443, "TCP", "ESTABLISHED"),
            ("8.8.8.8", 50125, "192.168.1.5", 443, "TCP", "ESTABLISHED"),
        ]
        self.cycle()
        page = self.get("/history-devices", ip="192.168.1.97")
        self.assertIn("Traffic Sources Missing from Device List", page)
        self.assertIn('>2</td><td class="wrap-cell">Unavailable</td>', page)
        self.assertIn('href="/history-connections?ip=192.168.1.97"', page)
        self.assertNotIn(">8.8.8.8</td>", self.get("/history-devices"))
        self.reader.devices.return_value += [("0200000000f0", "Ethernet PC", "192.168.1.97", True)]
        self.cycle()
        page = self.get("/history-devices", ip="192.168.1.97")
        self.assertIn(">Ethernet PC</td>", page)
        self.assertNotIn("Traffic Sources Missing from Device List", page)
