"""Storage reporting and selective clearing for the active history database."""

from contextlib import closing
from datetime import datetime, timezone
import sqlite3


LOG_TABLES = (
    "history_connections", "firewall_events", "firewall_config_samples",
    "detection_alerts", "detection_counts", "detection_watch_changes",
    "detection_watch_ip_conflicts", "detection_mac_ambiguities", "detection_watch_resolution",
    "siem_manual_incidents", "siem_incident_reviews", "siem_audit",
    "router_samples", "siem_events", "siem_packets", "siem_capture_sessions",
)
WATCH_TABLES = ("detection_watchlist", "detection_watchlist_mac", "detection_watch_aliases", "siem_watchlist")


def storage_usage(path):
    size = sum(file.stat().st_size for file in (path, *(path.with_name(path.name + suffix)
                                                       for suffix in ("-wal", "-shm", "-journal")))
               if file.is_file())
    reusable = 0
    if size:
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
            reusable = db.execute("PRAGMA freelist_count").fetchone()[0] * db.execute("PRAGMA page_size").fetchone()[0]
    return size, min(size, reusable)


def clear_records(db, *, keep_watchlist, keep_devices):
    # Only the known history tables are eligible. Configuration and trust are kept.
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA secure_delete=ON")
    tables = {name for name, in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    with db:
        targets = LOG_TABLES if keep_watchlist else LOG_TABLES + WATCH_TABLES
        for name in targets:
            if name in tables:
                db.execute(f"DELETE FROM {name}")
        if not keep_devices:
            if "history_devices" in tables:
                db.execute("""DELETE FROM history_devices AS device WHERE NOT EXISTS (
                    SELECT 1 FROM approved_devices AS trusted WHERE trusted.mac=device.mac
                    AND device.poll_id=(SELECT max(poll_id) FROM history_devices WHERE mac=trusted.mac))""")
            if "re550_clients" in tables:
                db.execute("""DELETE FROM re550_clients AS device WHERE NOT EXISTS (
                    SELECT 1 FROM approved_devices AS trusted WHERE trusted.mac=device.mac
                    AND device.read_id=(SELECT max(read_id) FROM re550_clients WHERE mac=trusted.mac))""")
            if "siem_devices" in tables:
                if "approved_devices" in tables:
                    db.execute("DELETE FROM siem_devices WHERE mac NOT IN (SELECT mac FROM approved_devices)")
                else:
                    db.execute("DELETE FROM siem_devices")
        if "history_reads" in tables:
            db.execute("""DELETE FROM history_reads AS read WHERE read.feed!='devices' OR read.status!='ok'
                OR NOT EXISTS (SELECT 1 FROM history_devices WHERE poll_id=read.poll_id)""")
            db.execute("DELETE FROM history_polls AS poll WHERE NOT EXISTS (SELECT 1 FROM history_devices WHERE poll_id=poll.id)")
        if "re550_reads" in tables:
            db.execute("DELETE FROM re550_reads AS read WHERE NOT EXISTS (SELECT 1 FROM re550_clients WHERE read_id=read.id)")
        stamp = datetime.now(timezone.utc).isoformat()
        if {"approved_devices", "detection_settings"} <= tables:
            db.execute("""INSERT OR IGNORE INTO detection_settings
                SELECT 'trusted_online_initialized',? WHERE EXISTS (SELECT 1 FROM approved_devices)""", (stamp,))
        if "siem_audit" in tables:
            db.execute("INSERT INTO siem_audit(observed_at,action,details) VALUES (?,?,?)",
                       (stamp, "History Cleared", "Trusted devices and settings preserved"))


def reclaim_space(db):
    try:
        db.execute("VACUUM")
        return db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] == 0
    except sqlite3.Error:
        return False


def clear_plain_database(path, **options):
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True, timeout=5)) as db:
        db.execute("PRAGMA temp_store=MEMORY")
        clear_records(db, **options)
        return reclaim_space(db)
