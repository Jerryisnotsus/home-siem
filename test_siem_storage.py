from contextlib import closing
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from unittest import TestCase

from siem_history import init_history, save_snapshot
from siem_sealed import LockedError, UnlockedHistory, Vault, initialize
from siem_storage import clear_plain_database, storage_usage
from siem_workbench import audit


TRUSTED = "020000000011"
OTHER = "020000000012"


class StorageTests(TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.path = root / "history.db"
        self.vault_path = root / "vault.db"
        self.key = root / "test-key.pem"
        with closing(sqlite3.connect(self.path)) as db, db:
            init_history(db)
            for minute in ("00", "01"):
                stamp = f"2026-01-01T12:{minute}:00+00:00"
                devices = [(TRUSTED, "Trusted fixture", "192.168.1.10", True, ()),
                           (OTHER, "Other fixture", "192.168.1.11", True, ())]
                connections = [("192.168.1.10", 1111, "203.0.113.3", 443, "TCP", "ESTABLISHED")]
                save_snapshot(db, stamp, {"devices": (stamp, devices, None), "connections": (stamp, connections, None)},
                              (3, 3.0, 20), "2025-01-01T00:00:00+00:00")
            db.execute("INSERT OR IGNORE INTO approved_devices VALUES (?,?)", (TRUSTED, stamp))
            db.execute("INSERT INTO detection_watchlist_mac VALUES (?)", (OTHER,))
            db.execute("INSERT INTO siem_device_comments VALUES (?,?)", (TRUSTED, "Keep this comment"))
            db.execute("INSERT INTO detection_settings VALUES ('cooldown_minutes','5')")
            db.execute("INSERT INTO siem_manual_incidents(created_at,title,alerts) VALUES (?,?,'[]')",
                       (stamp, "Remove this incident"))
            audit(db, stamp, "Example action", "Clear this entry")

    def assert_logs_cleared(self, db):
        for table in ("history_connections", "firewall_events", "detection_alerts", "siem_manual_incidents"):
            self.assertEqual(db.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 0)
        self.assertIn((TRUSTED,), db.execute("SELECT mac FROM approved_devices").fetchall())
        self.assertEqual(db.execute("SELECT comment FROM siem_device_comments").fetchone(), ("Keep this comment",))
        self.assertEqual(db.execute("SELECT value FROM detection_settings WHERE name='cooldown_minutes'").fetchone(), ("5",))
        self.assertIsNotNone(db.execute("SELECT value FROM detection_settings WHERE name='trusted_online_initialized'").fetchone())
        self.assertEqual(db.execute("SELECT action FROM siem_audit").fetchall(), [("History Cleared",)])
        self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_plain_clear_can_keep_watchlist_and_device_history(self):
        self.assertGreater(storage_usage(self.path)[0], 0)
        clear_plain_database(self.path, keep_watchlist=True, keep_devices=True)
        with closing(sqlite3.connect(self.path)) as db:
            self.assert_logs_cleared(db)
            self.assertEqual(db.execute("SELECT count(*) FROM history_devices").fetchone()[0], 4)
            self.assertEqual(db.execute("SELECT mac FROM detection_watchlist_mac").fetchone(), (OTHER,))

    def test_vault_replaces_old_entries_and_always_keeps_trusted_devices(self):
        initialize(self.vault_path, self.key, self.path)
        vault = Vault(self.vault_path)
        vault.append_audit("Extra journal activity", "Remove this entry too")
        view = UnlockedHistory(vault, self.key)
        self.addCleanup(view.close)
        removed = self.key.with_suffix(".unplugged")
        self.key.rename(removed)
        with self.assertRaises(LockedError):
            view.clear_history(keep_watchlist=False, keep_devices=False)
        self.assertEqual(len(vault.previews()), 2)
        removed.rename(self.key)
        view.clear_history(keep_watchlist=False, keep_devices=False)
        self.assertEqual(len(vault.previews()), 1)
        with view.read_db() as db:
            self.assert_logs_cleared(db)
            rows = db.execute("SELECT mac,name,observed_at FROM history_devices").fetchall()
            self.assertEqual(rows, [(TRUSTED, "Trusted fixture", "2026-01-01T12:01:00+00:00")])
            self.assertEqual(db.execute("SELECT count(*) FROM detection_watchlist_mac").fetchone()[0], 0)
        self.assertGreater(storage_usage(self.vault_path)[0], 0)
