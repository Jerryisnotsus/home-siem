import argparse
import contextlib
from datetime import datetime, timedelta, timezone
import io
import json
import sqlite3
import unittest
from unittest.mock import AsyncMock

from siem_detections import approve_current, configure_or_review, watch_target
from siem_history import HistoryPoller, IncompleteRead


DEVICE = ("001122334455", "Test phone", "192.168.1.5", 1)
NEW_DEVICE = ("001122334466", "New device", "192.168.1.6", 1)
HIT = (DEVICE[2], 12345, "203.0.113.1", 443, "tcp", "ESTABLISHED")
OTHER = (*HIT[:2], "203.0.113.2", *HIT[3:])


class DetectionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.reader = AsyncMock()
        self.poller = HistoryPoller(self.db, self.reader, clock=lambda: self.now, spike_min=5)

    async def sample(self, devices, connections):
        self.now += timedelta(minutes=10)
        for feed, result in (("devices", devices), ("connections", connections)):
            method = getattr(self.reader, feed)
            method.side_effect = result if isinstance(result, Exception) else None
            method.return_value = result
        await self.poller.cycle()

    def alerts(self, rule):
        return self.db.execute("SELECT id,device,closed_at,verdict FROM detection_alerts WHERE rule=? ORDER BY id", (rule,)).fetchall()

    async def test_new_device_uses_complete_history_including_offline_records(self):
        await self.sample([(*DEVICE[:3], 0)], [HIT])
        self.assertEqual(self.alerts("new-device"), [])
        await self.sample([DEVICE, NEW_DEVICE], IncompleteRead("partial NAT"))
        self.assertEqual(self.alerts("new-device"), [])
        await self.sample([DEVICE, NEW_DEVICE], [HIT])
        await self.sample([DEVICE, NEW_DEVICE], [HIT])
        self.assertEqual([row[1] for row in self.alerts("new-device")], [NEW_DEVICE[0]])
        unseen_offline = ("001122334477", "Offline device", None, 0)
        await self.sample([DEVICE, NEW_DEVICE, unseen_offline], [HIT])
        self.assertEqual([row[1] for row in self.alerts("new-device")], [NEW_DEVICE[0], unseen_offline[0]])
        await self.sample(IncompleteRead("partial inventory"), [HIT])
        with self.assertRaises(SystemExit):
            approve_current(self.db)

    async def test_watchlist_episode_and_verdict(self):
        with self.db:
            self.db.execute("INSERT INTO detection_watchlist VALUES (?)", (HIT[2],))
        await self.sample(IncompleteRead("partial inventory"), [HIT])
        self.assertEqual(self.alerts("watchlist-hit"), [])
        await self.sample([DEVICE], [HIT])
        await self.sample([DEVICE], [HIT])
        await self.sample([DEVICE], IncompleteRead("partial NAT"))
        await self.sample(IncompleteRead("partial inventory"), [OTHER])
        rows = self.alerts("watchlist-hit")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][1:3], (DEVICE[0], None))
        args = argparse.Namespace(approve_current=False, watch_add=None, watch_remove=None,
                                  watch_list=False, alerts=False, verdict=[str(rows[0][0]), "false-alarm"])
        with contextlib.redirect_stdout(io.StringIO()):
            configure_or_review(self.db, args)
        await self.sample([DEVICE], [OTHER])
        self.assertIsNotNone(self.alerts("watchlist-hit")[0][2])
        self.assertEqual(self.alerts("watchlist-hit")[0][3], "false-alarm")
        await self.sample([DEVICE], [HIT])
        self.assertEqual(len(self.alerts("watchlist-hit")), 2)

    async def test_spike_baseline_counts_only_complete_prior_days(self):
        for _ in range(2):
            await self.sample([DEVICE], [HIT])
            self.now += timedelta(days=1)
        await self.sample([DEVICE], IncompleteRead("partial NAT"))
        self.now += timedelta(days=1)
        await self.sample([DEVICE], [HIT] * 10)
        self.assertEqual(self.alerts("connection-spike"), [])
        self.now += timedelta(days=1)
        await self.sample([DEVICE], [HIT] * 10)
        self.assertEqual(len(self.alerts("connection-spike")), 1)
        await self.sample(IncompleteRead("partial inventory"), [OTHER])
        await self.sample([DEVICE], [])
        self.assertIsNone(self.alerts("connection-spike")[0][2])
        await self.sample([DEVICE], [HIT])
        self.assertIsNotNone(self.alerts("connection-spike")[0][2])
        self.assertEqual(self.db.execute("SELECT count(*) FROM detection_counts").fetchone()[0], 5)

    def watch_command(self, **options):
        args = argparse.Namespace(**({"approve_current": False, "watch_add": None, "watch_remove": None,
                                     "watch_list": False, "watch_ambiguities": False, "watch_history": False,
                                     "alerts": False, "verdict": None} | options))
        with contextlib.redirect_stdout(io.StringIO()) as output:
            configure_or_review(self.db, args)
        return output.getvalue()

    async def test_mac_watch_uses_same_poll_ip_and_keeps_episode_across_ip_change(self):
        self.watch_command(watch_add="00:11:22:33:44:55")
        moved = (*DEVICE[:2], "192.168.1.25", 1)
        moved_hit = (moved[2], *HIT[1:])
        await self.sample([DEVICE], [OTHER])  # Establish a mapped hit at the original IP.
        await self.sample([moved], [HIT, moved_hit])
        self.assertEqual(len(self.alerts("watchlist-hit")), 1)
        evidence = json.loads(self.db.execute("SELECT evidence FROM detection_alerts WHERE subject=?",
                                              ("mac:" + DEVICE[0],)).fetchone()[0])
        self.assertEqual((evidence["mac"], evidence["ip"]), (DEVICE[0], DEVICE[2]))
        await self.sample([moved], [HIT])  # Old IP traffic alone is a verified non-match.
        self.assertIsNotNone(self.alerts("watchlist-hit")[0][2])
        await self.sample([moved], [moved_hit])
        evidence = json.loads(self.db.execute("SELECT evidence FROM detection_alerts ORDER BY id DESC LIMIT 1").fetchone()[0])
        self.assertEqual((evidence["mac"], evidence["ip"]), (DEVICE[0], moved[2]))

    async def test_mac_watch_ignores_offline_ambiguous_and_gap_without_rearming(self):
        self.watch_command(watch_add=DEVICE[0])
        offline = (*DEVICE[:3], 0)
        conflict = (*NEW_DEVICE[:2], DEVICE[2], 1)
        await self.sample([offline], [HIT])
        await self.sample([DEVICE, conflict], IncompleteRead("partial"))
        self.assertEqual(self.watch_command(watch_ambiguities=True), "")
        await self.sample([DEVICE, conflict], [HIT])
        self.assertEqual(self.alerts("watchlist-hit"), [])
        record = json.loads(self.watch_command(watch_ambiguities=True))
        self.assertEqual((record["mac"], record["ip"], record["claiming_macs"]),
                         (DEVICE[0], DEVICE[2], [DEVICE[0], NEW_DEVICE[0]]))
        await self.sample([DEVICE, (*conflict[:3], 0)], [HIT])
        await self.sample([DEVICE, conflict], [HIT])
        await self.sample([offline], [HIT])
        await self.sample([DEVICE], [HIT])
        self.assertEqual(len(self.alerts("watchlist-hit")), 1)
        self.assertIsNone(self.alerts("watchlist-hit")[0][2])

    async def test_watch_formats_and_remove_both_types(self):
        for value in (" AA:BB:CC:DD:EE:FF ", "AA-BB-CC-DD-EE-FF", "aabb.ccdd.eeff", "AABBCCDDEEFF"):
            self.assertEqual(watch_target(value), ("mac", "aabbccddeeff"))
        self.assertEqual(watch_target("2001:0db8::1"), ("ip", "2001:db8::1"))
        for value in ("00:11-22:33:44:55", "00 11 22 33 44 55", "fe80::1%3"):
            with self.assertRaises(ValueError):
                watch_target(value)
        self.watch_command(watch_add="00:11:22:33:44:55")
        self.watch_command(watch_add="0011.2233.4455")
        self.watch_command(watch_add=HIT[2])
        self.assertEqual(self.watch_command(watch_list=True).splitlines(),
                         [HIT[2], "MAC " + DEVICE[0] + ": awaiting complete poll"])
        await self.sample([DEVICE], [HIT])
        self.watch_command(watch_remove="00-11-22-33-44-55")
        self.assertEqual(self.watch_command(watch_list=True).splitlines(), [HIT[2]])
        self.watch_command(watch_remove=HIT[2])
        self.assertEqual(self.watch_command(watch_list=True), "")
        self.assertTrue(all(alert[2] for alert in self.alerts("watchlist-hit")))

    async def test_local_ip_follows_original_mac_after_reassignment(self):
        await self.sample([DEVICE], [HIT])
        self.watch_command(watch_add=DEVICE[2])
        moved = (*DEVICE[:2], "192.168.1.25", 1)
        replacement = (*NEW_DEVICE[:2], DEVICE[2], 1)
        await self.sample([moved, replacement], [HIT])  # The old IP belongs to someone else.
        self.assertEqual(self.alerts("watchlist-hit"), [])
        self.assertIn("current IPs 192.168.1.25", self.watch_command(watch_list=True))
        record = json.loads(self.watch_command(watch_history=True).splitlines()[0])
        self.assertEqual((record["previous_ips"], record["current_ips"]), ([DEVICE[2]], [moved[2]]))
        await self.sample([replacement], IncompleteRead("partial NAT"))
        self.assertIn("current IPs 192.168.1.25", self.watch_command(watch_list=True))
        await self.sample([moved, replacement], [(moved[2], *HIT[1:])])
        self.assertEqual([row[1] for row in self.alerts("watchlist-hit")], [DEVICE[0]])
        self.watch_command(watch_remove=DEVICE[2])
        self.assertIn("current IPs 192.168.1.25", self.watch_command(watch_list=True))
        self.watch_command(watch_add=DEVICE[2])
        self.assertIn(f"MAC {NEW_DEVICE[0]}: current IPs {DEVICE[2]}", self.watch_command(watch_list=True))
        self.assertEqual(self.db.execute("SELECT count(*) FROM detection_watch_aliases").fetchone(), (0,))
        self.watch_command(watch_remove=DEVICE[0])
        self.watch_command(watch_remove=NEW_DEVICE[0])
        self.assertEqual(self.watch_command(watch_list=True), "")

    async def test_adding_mac_resolves_immediately_from_complete_inventory(self):
        await self.sample([DEVICE, (*NEW_DEVICE[:3], 0)], [HIT])
        self.watch_command(watch_add=DEVICE[0])
        self.watch_command(watch_add=NEW_DEVICE[0])
        listing = self.watch_command(watch_list=True)
        self.assertIn(f"MAC {DEVICE[0]}: current IPs {DEVICE[2]}", listing)
        self.assertIn(f"MAC {NEW_DEVICE[0]}: current IPs unresolved", listing)
        self.assertEqual(self.alerts("watchlist-hit"), [])

    async def test_last_known_ip_adds_offline_mac_but_rejects_ambiguous_history(self):
        offline = (*DEVICE[:3], 0)
        await self.sample([offline], [HIT])
        await self.sample([NEW_DEVICE], [OTHER])
        message = self.watch_command(watch_add=DEVICE[2])
        self.assertIn(f"Watching MAC {DEVICE[0]} from its last known address.", message)
        self.assertEqual(self.db.execute("SELECT ips FROM detection_watch_resolution").fetchone(), ("[]",))
        self.watch_command(watch_remove=DEVICE[0])
        conflicting = (*NEW_DEVICE[:2], DEVICE[2], 0)
        await self.sample([offline, conflicting], [OTHER])
        with self.assertRaisesRegex(SystemExit, "multiple MACs"):
            self.watch_command(watch_add=DEVICE[2])
        self.assertEqual(self.watch_command(watch_list=True), "")

    async def test_local_ambiguity_and_ipv6_following_multiple_addresses(self):
        v6a, v6b = "2001:db8:1::5", "2001:db8:1::6"
        with self.assertRaisesRegex(SystemExit, "IPv6 unavailable"):
            self.watch_command(watch_add=v6a)
        conflict = (*NEW_DEVICE[:2], DEVICE[2], 1)
        await self.sample([DEVICE, conflict], [HIT])
        with self.assertRaisesRegex(SystemExit, "multiple online MACs"):
            self.watch_command(watch_add=DEVICE[2])
        phone = (*DEVICE, (v6a, v6b))
        rows = [(addr, 60000, "2001:db8:2::10", 443, "tcp", "ESTABLISHED") for addr in (v6a, v6b)]
        await self.sample([phone], rows)
        self.watch_command(watch_add=v6a)
        self.assertIn(f"current IPs {DEVICE[2]}, {v6a}, {v6b}", self.watch_command(watch_list=True))
        await self.sample([phone], rows)
        evidence = json.loads(self.db.execute("SELECT evidence FROM detection_alerts WHERE rule='watchlist-hit'").fetchone()[0])
        self.assertEqual(evidence["ips"], [v6a, v6b])
        self.watch_command(watch_add="2001:db8:2::10")
        self.assertIn("2001:db8:2::10\n", self.watch_command(watch_list=True))


if __name__ == "__main__":
    unittest.main()
