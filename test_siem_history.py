import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from siem_history import GatewayReader, HistoryPoller, connection_rows, device_rows, poll_lock, run


DEVICES = """<title>Device List</title><table class="table100">
<tr><th scope="row">MAC Address</th><td class="col2">00:11:22:33:44:55</td></tr>
<tr><th scope="row">IPv4 Address / Name</th><td class="col2">192.168.1.5 / &lt;script&gt;</td></tr>
<tr><th scope="row">Status</th><td class="col2">on</td></tr></table>"""
NAT = """<title>NAT Table</title><table><tr><th>Total sessions in use</th><td>1</td></tr></table>
<table><tr><th>Protocol</th><th>Source Address</th><th>Source Port</th>
<th>Destination Address</th><th>Destination Port</th><th>TCP State</th></tr>
<tr><td>tcp</td><td>192.168.1.5</td><td>51111</td><td>203.0.113.1</td><td>443</td><td>ESTABLISHED</td></tr></table>"""


class HistoryTests(unittest.IsolatedAsyncioTestCase):
    async def test_live_interval_change_reschedules_sleep(self):
        args = SimpleNamespace(interval=60, timeout=1, firewall_timeout=None, baseline_days=3,
                               spike_factor=3, spike_min=20, once=False)
        changed = asyncio.Event()
        reader = AsyncMock()
        reader.devices.return_value = device_rows(DEVICES)
        reader.connections.return_value = connection_rows(NAT)
        snapshots = []

        def update():
            args.interval = 1
            changed.set()

        def after_snapshot(reads):
            snapshots.append(reads)
            if len(snapshots) == 1:
                asyncio.get_running_loop().call_later(0.05, update)
                return True
            return False

        with sqlite3.connect(":memory:") as db:
            await asyncio.wait_for(run(db, reader, args, on_snapshot=after_snapshot, interval_changed=changed), timeout=4)
        self.assertEqual(len(snapshots), 2)

    async def test_gap_backoff_recovery_and_retention(self):
        now = [datetime(2026, 1, 1, tzinfo=timezone.utc)]
        reader = AsyncMock()
        reader.devices.return_value = device_rows(DEVICES)
        reader.connections.side_effect = [connection_rows(NAT), asyncio.TimeoutError(), connection_rows(NAT)]
        with sqlite3.connect(":memory:") as db:
            poll = HistoryPoller(db, reader, clock=lambda: now[0])
            await poll.cycle()
            now[0] += timedelta(minutes=1)
            await poll.cycle()
            now[0] += timedelta(minutes=1)
            await poll.cycle()
            self.assertEqual(reader.connections.await_count, 2)
            self.assertEqual(db.execute("SELECT status,row_count FROM history_reads WHERE feed='connections' ORDER BY poll_id").fetchall(),
                             [("ok", 1), ("gap", None), ("gap", None)])
            self.assertEqual(db.execute("SELECT count(*) FROM history_connections").fetchone(), (1,))
            self.assertEqual(db.execute("SELECT DISTINCT online FROM history_devices").fetchall(), [(1,)])
            now[0] += timedelta(days=31)
            await poll.cycle()
            self.assertEqual(db.execute("SELECT count(*) FROM history_polls").fetchone(), (1,))
            self.assertEqual(db.execute("SELECT count(*) FROM history_connections").fetchone(), (1,))

    async def test_expired_session_recreated(self):
        expired, fresh = AsyncMock(), AsyncMock()
        expired.get_raw_page.return_value = "<title>Login</title>"
        fresh.get_raw_page.return_value = NAT
        reader = GatewayReader("192.168.1.254", "test-only")
        with patch("home_siem.create_gateway_client", side_effect=[expired, fresh]):
            with self.assertRaises(ValueError):
                await reader.connections()
            expired.close.assert_awaited_once()
            self.assertEqual(await reader.connections(), connection_rows(NAT))
            await reader.close()
            fresh.close.assert_awaited_once()

    def test_rejects_empty_login_and_partial(self):
        for parser in (device_rows, connection_rows):
            for page in ("", "<title>Login</title>", "<title>Other</title>"):
                with self.subTest(parser=parser.__name__, page=page), self.assertRaises(ValueError):
                    parser(page)
        with self.assertRaises(ValueError):
            connection_rows(NAT.replace("in use</th><td>1", "in use</th><td>2"))
        with self.assertRaises(ValueError):
            device_rows(DEVICES.replace(">on<", ">unknown<"))
        self.assertEqual(device_rows(DEVICES)[0][1], "<script>")

    def test_single_poller(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "poll.lock"
            with poll_lock(path):
                with self.assertRaises(SystemExit), poll_lock(path):
                    pass
            with poll_lock(path):
                pass


if __name__ == "__main__":
    unittest.main()
