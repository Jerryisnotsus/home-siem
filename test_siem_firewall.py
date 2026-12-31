import asyncio
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import AsyncMock

from siem_dashboard import read_page
from siem_detections import latest_watch_inventory
from siem_firewall import firewall_config, firewall_rows
from siem_history import HistoryPoller, connection_rows, device_rows
from test_siem_history import DEVICES, NAT


def log_page(rows=(), ports=False):
    columns = ("No.", "Date/Time", "SourceIP", "DestinationIP", "Proto", "Reason")
    if ports:
        columns += ("Source Port", "Destination Port")
    head = "<tr>" + "".join(f"<th>{name}</th>" for name in columns) + "</tr>"
    body = "".join("<tr>" + "".join(f"<td>{field}</td>" for field in row) + "</tr>" for row in rows)
    return f'<title>Logs</title><table class="grid"><thead>{head}</thead><tbody>{body}</tbody></table>'


def packet(number, stamp, reason="Policy"):
    return number, stamp, "192.168.1.5", "203.0.113.1", "TCP", reason


class FirewallTests(unittest.IsolatedAsyncioTestCase):
    def test_parser_validates_shape_and_reads_only_reported_ports(self):
        stamp = "2026-12-24T08:00:00.123456"
        entry = packet(1, stamp)
        self.assertEqual(firewall_rows(log_page()), [])
        saved = firewall_rows(log_page([entry]))[0]
        self.assertEqual(saved[1:3], (stamp, datetime.fromisoformat(stamp).astimezone(timezone.utc).isoformat()))
        self.assertEqual(saved[5:7], (None, None))
        self.assertEqual(firewall_rows(log_page([(*entry, 49152, 443)], ports=True))[0][5:7], (49152, 443))
        for bad in ("", "<title>Login</title>", "<title>Logs</title>",
                    log_page([entry[:-1]]), log_page([entry]).replace("SourceIP", "Unknown")):
            with self.subTest(page=bad), self.assertRaises(ValueError):
                firewall_rows(bad)

    def test_configuration_rejects_missing_controls(self):
        status = "".join(f'<tr><th scope="row">{key}</th><td>{value}</td></tr>' for key, value in (
            ("Packet Filter", "On"), ("IP Passthrough", "Off"), ("NAT Default Server", "Off"), ("Firewall Advanced", "On")))
        self.assertTrue(firewall_config("firewall_status", "<table>" + status + "</table>")["packet_filter_enabled"])
        advanced = "".join(f'<select name="{name}"><option selected value="on">On</option></select>' for name in (
            "downstream_echo_rqst_drop", "downstream_echo_rqst_drop_lan", "icmp_downstream_echo_rqst_drop_wan",
            "reflexive", "algesp", "algsip"))
        self.assertTrue(firewall_config("firewall_advanced", advanced)["reflexive_acl"])
        for feed in ("firewall_status", "firewall_advanced"):
            with self.assertRaises(ValueError):
                firewall_config(feed, "<title>Unrecognized</title>")

    async def test_collection_backoff_reset_dedup_and_retention(self):
        now = [datetime.now(timezone.utc).replace(microsecond=0)]
        stamp = (now[0] - timedelta(minutes=1)).isoformat()
        first = firewall_rows(log_page([packet(41, stamp), packet(42, stamp)]))
        after_reset = firewall_rows(log_page([
            packet(1, stamp), packet(2, stamp), packet(3, (now[0] + timedelta(seconds=5)).isoformat(), "Reset"),
        ]))
        reader = AsyncMock()
        reader.devices.return_value = device_rows(DEVICES)
        reader.connections.return_value = connection_rows(NAT)
        reader.firewall.side_effect = [first, asyncio.TimeoutError(), after_reset, []]
        reader.firewall_status.return_value = {"packet_filter_enabled": True}
        reader.firewall_advanced.return_value = {"sip_alg": False}
        with tempfile.TemporaryDirectory() as folder, closing(sqlite3.connect(Path(folder) / "firewall.db")) as db:
            path = Path(folder) / "firewall.db"
            db.executescript("""
                CREATE TABLE router_samples(id INTEGER PRIMARY KEY, collected_at TEXT, feed TEXT, payload TEXT);
                INSERT INTO router_samples VALUES (1,'2020-01-01T00:00:00+00:00','firewall','{"entries":[]}');
                INSERT INTO router_samples VALUES (2,'2020-01-01T00:00:00+00:00','packet_filter',
                                                    '{"rules":["Pass packets that match TCP"]}');
            """)
            poller = HistoryPoller(db, reader, clock=lambda: now[0], firewall_timeout=1)
            for _ in range(4):
                await poller.cycle()
                now[0] += timedelta(minutes=1)
            self.assertEqual(db.execute("SELECT status,row_count FROM history_reads WHERE feed='firewall' ORDER BY poll_id").fetchall(),
                             [("ok", 2), ("gap", None), ("gap", None), ("ok", 3)])
            self.assertEqual(db.execute("SELECT entry_number,reason FROM firewall_events ORDER BY id").fetchall(),
                             [(41, "Policy"), (42, "Policy"), (3, "Reset")])
            self.assertEqual(reader.connections.await_count, 4)
            self.assertEqual(reader.firewall.await_count, 3)
            self.assertIsNotNone(latest_watch_inventory(db)[0])
            self.assertEqual(db.execute("SELECT count(*) FROM detection_alerts").fetchone(), (0,))
            _, page, _ = read_page(path, "firewall", {"ip": ["192.168.1.5"], "protocol": ["tcp"], "reason": ["Policy"]}, "test")
            self.assertIn('name="reason"', page)
            self.assertEqual(page.count('class="firewall-card '), 3)
            self.assertIn('class="firewall-card firewall-ok"><h2>Firewall Log</h2><strong>OK</strong>', page)
            self.assertNotIn("Packet Filter Rules", page)
            config_tabs, config, _ = read_page(path, "firewall-configuration", {}, "test")
            self.assertIn('href="/firewall-configuration" aria-current="page"', config_tabs)
            self.assertIn('>Packet Filter</td><td class="wrap-cell">Enabled', config)
            self.assertIn("<dt>Last Success</dt>", page)
            self.assertIn(">IP Passthrough</td><td class=\"wrap-cell\">Unavailable", config)
            self.assertLess(page.index('class="firewall-cards"'), page.index('data-panel="Firewall Events"'))
            self.assertIn("Counts by Reason", page)
            self.assertIn('>Policy</td><td class="wrap-cell">2</td>', page)
            self.assertNotIn(">Reset</td>", page)
            self.assertNotIn(">Source Port</th>", page)
            self.assertNotIn("Pass packets that match TCP", page)
            reader.packet_filter.assert_not_awaited()
            self.assertIn("Disabled</td>", config)
            now[0] += timedelta(days=31)
            await poller.cycle()
            self.assertEqual(db.execute("SELECT count(*) FROM firewall_events").fetchone(), (0,))
            self.assertEqual(db.execute("SELECT count(*) FROM firewall_config_samples").fetchone(), (2,))
            self.assertEqual(db.execute("SELECT count(*) FROM router_samples").fetchone(), (2,))
            self.assertEqual(db.execute("SELECT status,row_count FROM history_reads WHERE feed='firewall'").fetchone(), ("ok", 0))
