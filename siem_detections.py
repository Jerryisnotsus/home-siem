"""Step 2 detections over complete BGW320 snapshots."""

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import re
from statistics import median


SCHEMA = """
CREATE TABLE IF NOT EXISTS approved_devices (
    mac TEXT PRIMARY KEY, approved_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS detection_settings (
    name TEXT PRIMARY KEY, value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS detection_watchlist (
    ip TEXT PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS detection_watchlist_mac (
    mac TEXT PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS detection_watch_aliases (
    original_ip TEXT PRIMARY KEY, mac TEXT NOT NULL
);
DELETE FROM detection_watch_aliases;
CREATE TABLE IF NOT EXISTS detection_watch_resolution (
    mac TEXT PRIMARY KEY, observed_at TEXT NOT NULL, ips TEXT NOT NULL, ambiguous TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS detection_watch_changes (
    poll_id INTEGER NOT NULL REFERENCES history_polls(id) ON DELETE CASCADE,
    mac TEXT NOT NULL, observed_at TEXT NOT NULL, previous_ips TEXT NOT NULL, current_ips TEXT NOT NULL,
    PRIMARY KEY(poll_id,mac)
);
CREATE TABLE IF NOT EXISTS detection_watch_ip_conflicts (
    poll_id INTEGER NOT NULL REFERENCES history_polls(id) ON DELETE CASCADE,
    mac TEXT NOT NULL, observed_at TEXT NOT NULL, ip TEXT NOT NULL,
    claiming_macs TEXT NOT NULL, PRIMARY KEY(poll_id,mac,ip)
);
CREATE TABLE IF NOT EXISTS detection_mac_ambiguities (
    poll_id INTEGER NOT NULL REFERENCES history_polls(id) ON DELETE CASCADE,
    mac TEXT NOT NULL, observed_at TEXT NOT NULL, ip TEXT NOT NULL,
    claiming_macs TEXT NOT NULL, PRIMARY KEY(poll_id, mac)
);
CREATE TABLE IF NOT EXISTS detection_alerts (
    id INTEGER PRIMARY KEY, observed_at TEXT NOT NULL, rule TEXT NOT NULL,
    subject TEXT NOT NULL, device TEXT, evidence TEXT NOT NULL,
    closed_at TEXT, verdict TEXT CHECK(verdict IN ('real','false-alarm')), reviewed_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS detection_active_alert
    ON detection_alerts(rule, subject) WHERE closed_at IS NULL;
CREATE INDEX IF NOT EXISTS detection_alert_subject ON detection_alerts(rule, subject);
CREATE TABLE IF NOT EXISTS detection_counts (
    poll_id INTEGER NOT NULL REFERENCES history_polls(id) ON DELETE CASCADE,
    mac TEXT NOT NULL, observed_at TEXT NOT NULL, connections INTEGER NOT NULL,
    PRIMARY KEY (poll_id, mac)
);
CREATE INDEX IF NOT EXISTS detection_baseline ON detection_counts(mac, observed_at);
"""


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def add_alert(db, stamp, rule, subject, device, evidence):
    cooldown = db.execute("SELECT value FROM detection_settings WHERE name='cooldown_minutes'").fetchone()
    if cooldown and int(cooldown[0]):
        since = (datetime.fromisoformat(stamp) - timedelta(minutes=int(cooldown[0]))).isoformat()
        if db.execute("""SELECT 1 FROM detection_alerts
                         WHERE rule=? AND subject=? AND closed_at>=? LIMIT 1""", (rule, subject, since)).fetchone():
            return
    db.execute("""
        INSERT INTO detection_alerts(observed_at,rule,subject,device,evidence)
        VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING
    """, (stamp, rule, subject, device, json.dumps(evidence)))


def close_alert(db, stamp, rule, subject):
    db.execute("UPDATE detection_alerts SET closed_at=? WHERE rule=? AND subject=? AND closed_at IS NULL",
               (stamp, rule, subject))


def inventory_claims(devices, online_only=True):
    owners = defaultdict(list)
    for mac, name, primary, online, *extra in devices:
        if online_only and not online:
            continue
        ips = set()
        for ip in (primary, *(extra[0] if extra else ())):
            if ip:
                try:
                    ips.add(str(ipaddress.ip_address(ip)))
                except ValueError:
                    continue
        for ip in ips:
            owners[ip].append((mac, name))
    return owners


def watch_target(value):
    value = value.strip()
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        patterns = (r"[0-9a-f]{12}", r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}",
                    r"(?:[0-9a-f]{2}-){5}[0-9a-f]{2}", r"(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}")
        if any(re.fullmatch(pattern, value, re.I) for pattern in patterns):
            return "mac", re.sub(r"[:.\-]", "", value).lower()
        raise ValueError("Enter one IPv4 address, IPv6 address, or MAC address.") from None
    if getattr(address, "scope_id", None):
        raise ValueError("Enter an IPv6 address without an interface zone.")
    return "ip", str(address)


def is_local_address(address, inventory):
    private_ranges = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10")
    if str(address) in inventory or any(address in ipaddress.ip_network(network) for network in private_ranges):
        return True
    # The gateway shows globally scoped IPv6 on the LAN. Treat its reported /64s as local.
    return address.version == 6 and any(
        address in ipaddress.ip_network((ip, 64), strict=False) for ip in inventory if ":" in ip)


def trusted_device_alerts(db, poll_id, stamp, devices, initialized):
    online = {device[0]: device for device in devices if device[3]}
    if not initialized:
        db.execute("DELETE FROM approved_devices")
        db.executemany("INSERT INTO approved_devices VALUES (?,?)", ((mac, stamp) for mac in online))
        db.execute("INSERT INTO detection_settings VALUES ('trusted_online_initialized',?)", (stamp,))
        db.execute("UPDATE detection_alerts SET closed_at=? WHERE rule='new-device' AND closed_at IS NULL", (stamp,))
        return
    trusted = {mac for (mac,) in db.execute("SELECT mac FROM approved_devices")}
    untrusted = online.keys() - trusted
    active = {mac for (mac,) in db.execute(
        "SELECT subject FROM detection_alerts WHERE rule='new-device' AND closed_at IS NULL"
    )}
    for mac in active - untrusted:
        close_alert(db, stamp, "new-device", mac)
    for mac in sorted(untrusted - active):
        _, name, ip, *_ = online[mac]
        add_alert(db, stamp, "new-device", mac, mac,
                  {"poll_id": poll_id, "name": name, "ip": ip, "online": True, "basis": "untrusted-join"})


def first_seen_alerts(db, poll_id, stamp):
    new_devices = db.execute("""
        SELECT current.mac,current.name,current.ip,current.online
        FROM history_devices current
        WHERE current.poll_id=:poll_id
          AND NOT EXISTS (SELECT 1 FROM approved_devices a WHERE a.mac=current.mac)
          AND EXISTS (
              SELECT 1 FROM history_reads connections
              JOIN history_reads inventory USING (poll_id)
              WHERE connections.poll_id<:poll_id AND connections.feed='connections'
                AND connections.status='ok' AND inventory.feed='devices' AND inventory.status='ok'
          )
          AND NOT EXISTS (
              SELECT 1 FROM history_devices prior
              JOIN history_reads connections ON connections.poll_id=prior.poll_id
              WHERE prior.mac=current.mac AND prior.poll_id<:poll_id
                AND connections.feed='connections' AND connections.status='ok'
          )
    """, {"poll_id": poll_id}).fetchall()
    for mac, name, ip, online in new_devices:
        add_alert(db, stamp, "new-device", mac, mac,
                  {"poll_id": poll_id, "name": name, "ip": ip, "online": bool(online),
                   "basis": "first-seen"})


def detect(db, poll_id, reads, baseline_days, spike_factor, spike_min, *, trusted_policy=False):
    devices = reads["devices"][1]
    connections = reads["connections"][1]
    if not devices or not connections:
        return
    stamp = reads["connections"][0]
    options = dict(db.execute("SELECT name,value FROM detection_settings"))
    baseline_days = int(options.get("baseline_days", baseline_days))
    spike_factor = float(options.get("spike_factor", spike_factor))
    spike_min = int(options.get("spike_min", spike_min))
    claims = inventory_claims(devices)
    owners = {ip: people[0] for ip, people in claims.items() if len(people) == 1}
    if trusted_policy or "trusted_online_initialized" in options:
        trusted_device_alerts(db, poll_id, stamp, devices, "trusted_online_initialized" in options)
    else:
        first_seen_alerts(db, poll_id, stamp)

    observed = inventory_claims(devices, online_only=False)
    watched = {ip for (ip,) in db.execute("SELECT ip FROM detection_watchlist")
               if not is_local_address(ipaddress.ip_address(ip), observed)}
    watched_macs = {row[0] for row in db.execute("SELECT mac FROM detection_watchlist_mac")}
    mac_targets = defaultdict(list)
    ambiguous = defaultdict(list)
    for ip, people in claims.items():
        for mac, name in people:
            if mac not in watched_macs:
                continue
            if len(people) == 1:
                mac_targets[mac].append((ip, name))
            else:
                ambiguous[mac].append(ip)
                db.execute("INSERT INTO detection_watch_ip_conflicts VALUES (?,?,?,?,?)",
                           (poll_id, mac, stamp, ip, json.dumps(sorted(owner for owner, _ in people))))
    for mac in watched_macs:
        save_resolution(db, poll_id, stamp, mac, [ip for ip, _ in mac_targets[mac]], ambiguous[mac])
    match_ips = watched | {ip for targets in mac_targets.values() for ip, _ in targets}
    matches = defaultdict(list)
    counts = Counter({mac: 0 for mac, _ in owners.values()})
    for connection in connections:
        source, _, destination, *_ = connection
        for ip in {source, destination} & match_ips:
            matches[ip].append(connection)
        if source in owners:
            counts[owners[source][0]] += 1
    for ip in watched:
        if ip in matches:
            devices_seen = sorted({owners[address][0] for row in matches[ip]
                                   for address in (row[0], row[2]) if address in owners})
            add_alert(db, stamp, "watchlist-hit", ip, ", ".join(devices_seen) or None,
                      {"poll_id": poll_id, "connections": len(matches[ip]), "sample": matches[ip][:5]})
        else:
            close_alert(db, stamp, "watchlist-hit", ip)

    for mac, targets in mac_targets.items():
        subject = "mac:" + mac
        hit_ips = sorted(ip for ip, _ in targets if ip in matches)
        if hit_ips:
            hit_rows = {row for ip in hit_ips for row in matches[ip]}
            add_alert(db, stamp, "watchlist-hit", subject, mac,
                      {"poll_id": poll_id, "mac": mac, "ip": hit_ips[0], "ips": hit_ips, "name": targets[0][1],
                       "connections": len(hit_rows), "sample": sorted(hit_rows, key=repr)[:5]})
        elif targets and not ambiguous[mac]:
            close_alert(db, stamp, "watchlist-hit", subject)

    today = datetime.fromisoformat(stamp).replace(hour=0, minute=0, second=0, microsecond=0)
    names = {mac: name for mac, name in owners.values()}
    for mac, count in counts.items():
        daily = defaultdict(list)
        prior = db.execute("""
            SELECT substr(observed_at,1,10),connections FROM detection_counts
            WHERE mac=? AND observed_at>=? AND observed_at<?
        """, (mac, (today - timedelta(days=28)).isoformat(), today.isoformat()))
        for day, value in prior:
            daily[day].append(value)
        if len(daily) >= baseline_days:
            baseline = median(median(values) for values in daily.values())
            if count >= spike_min and count > baseline * spike_factor:
                add_alert(db, stamp, "connection-spike", mac, mac,
                          {"poll_id": poll_id, "name": names[mac], "connections": count,
                           "baseline": baseline, "baseline_days": len(daily),
                           "factor": spike_factor, "minimum": spike_min})
            else:
                close_alert(db, stamp, "connection-spike", mac)
        db.execute("INSERT INTO detection_counts VALUES (?,?,?,?)", (poll_id, mac, stamp, count))


def save_resolution(db, poll_id, stamp, mac, ips, ambiguous=()):
    current = json.dumps(sorted(ips))
    previous = db.execute("SELECT ips FROM detection_watch_resolution WHERE mac=?", (mac,)).fetchone()
    old = previous[0] if previous else "[]"
    if old != current:
        db.execute("INSERT INTO detection_watch_changes VALUES (?,?,?,?,?) ON CONFLICT(poll_id,mac) DO UPDATE SET current_ips=excluded.current_ips",
                   (poll_id, mac, stamp, old, current))
    db.execute("""INSERT INTO detection_watch_resolution VALUES (?,?,?,?)
                  ON CONFLICT(mac) DO UPDATE SET observed_at=excluded.observed_at,
                      ips=excluded.ips, ambiguous=excluded.ambiguous""",
               (mac, stamp, current, json.dumps(sorted(ambiguous))))


def latest_watch_inventory(db):
    poll_id = db.execute("SELECT max(id) FROM history_polls").fetchone()[0]
    reads = dict(db.execute("""
        SELECT feed,status FROM history_reads WHERE poll_id=? AND feed IN ('devices','connections')
    """, (poll_id,)))
    if reads != {"devices": "ok", "connections": "ok"}:
        return None, []
    addresses = defaultdict(list)
    for mac, ip in db.execute("SELECT mac,ip FROM history_device_addresses WHERE poll_id=?", (poll_id,)):
        addresses[mac].append(ip)
    stamp = db.execute("SELECT observed_at FROM history_reads WHERE poll_id=? AND feed='connections'", (poll_id,)).fetchone()[0]
    devices = [(mac, name, ip, online, addresses[mac]) for mac, name, ip, online in
               db.execute("SELECT mac,name,ip,online FROM history_devices WHERE poll_id=?", (poll_id,))]
    return (poll_id, stamp), devices


def remove_mac_watch(db, mac, *, stamp=None):
    db.execute("DELETE FROM detection_watchlist_mac WHERE mac=?", (mac,))
    db.execute("DELETE FROM detection_watch_aliases WHERE mac=?", (mac,))
    db.execute("DELETE FROM detection_watch_resolution WHERE mac=?", (mac,))
    close_alert(db, stamp or utc_now(), "watchlist-hit", "mac:" + mac)


def save_mac_watch(db, mac, snapshot, online):
    db.execute("INSERT OR IGNORE INTO detection_watchlist_mac VALUES (?)", (mac,))
    if snapshot:
        ips = [ip for ip, people in online.items() if len(people) == 1 and people[0][0] == mac]
        ambiguous = [ip for ip, people in online.items() if len(people) > 1 and any(owner == mac for owner, _ in people)]
        save_resolution(db, *snapshot, mac, ips, ambiguous)
    return f"Watching MAC {mac}."


def last_ip_claimants(db, ip, poll_id):
    rows = db.execute("""
        WITH claims AS (
            SELECT poll_id,mac FROM history_devices WHERE ip=:ip
            UNION
            SELECT poll_id,mac FROM history_device_addresses WHERE ip=:ip
        ), latest AS (
            SELECT max(claims.poll_id) AS poll_id FROM claims
            JOIN history_reads r ON r.poll_id=claims.poll_id AND r.feed='connections' AND r.status='ok'
            WHERE claims.poll_id<=:poll_id
        )
        SELECT d.mac,d.name,d.online
        FROM latest JOIN claims USING(poll_id)
        JOIN history_devices d ON d.poll_id=claims.poll_id AND d.mac=claims.mac
    """, {"ip": ip, "poll_id": poll_id}).fetchall()
    online = [(mac, name) for mac, name, active in rows if active]
    return online or [(mac, name) for mac, name, _ in rows]


def resolve_watch_add(db, kind, value):
    snapshot, devices = latest_watch_inventory(db)
    online = inventory_claims(devices)
    if kind == "mac":
        return kind, value, snapshot, online, False
    observed = inventory_claims(devices, online_only=False)
    address = ipaddress.ip_address(value)
    if address.version == 6 and (not snapshot or not any(":" in ip for ip in observed)
            or not db.execute("""SELECT 1 FROM history_connections WHERE poll_id=?
                                 AND (instr(source_ip,':') > 0 OR instr(destination_ip,':') > 0) LIMIT 1""",
                              (snapshot[0],)).fetchone()):
        raise SystemExit("IPv6 unavailable: a complete poll must report IPv6 in both the inventory and connections.")
    if not is_local_address(address, observed):
        return kind, value, snapshot, online, False
    owners = online.get(value, [])
    historical = not owners and snapshot is not None
    if historical:
        owners = last_ip_claimants(db, value, snapshot[0])
    if len(owners) != 1:
        if owners:
            reason = "multiple MACs share the last reported address" if historical else "multiple online MACs claim it"
        else:
            reason = "no MAC in complete history has this address" if snapshot else "the latest poll is missing or incomplete"
        raise SystemExit(f"Cannot add local IP {value}: {reason}. Use a known MAC or try after a complete poll.")
    return "mac", owners[0][0], snapshot, online, historical


def change_watch(db, kind, value, adding, expected=None, *, stamp=None):
    with db:
        db.execute("BEGIN IMMEDIATE")
        resolved = resolve_watch_add(db, kind, value) if adding else (kind, value, None, {}, False)
        resolved_kind, resolved_value, snapshot, online, historical = resolved
        if expected is not None and expected != f"{resolved_kind}:{resolved_value}":
            raise ValueError("The watch target changed. Open the preview again before confirming.")
        if not adding:
            if kind == "mac":
                remove_mac_watch(db, value, stamp=stamp)
                return f"Removed MAC watch {value}."
            removed = db.execute("DELETE FROM detection_watchlist WHERE ip=?", (value,)).rowcount
            if not removed:
                return f"No fixed IP watch for {value}. Remove a linked watch by its MAC."
            close_alert(db, stamp or utc_now(), "watchlist-hit", value)
            return f"Removed watch for {value}."

        if resolved_kind == "ip":
            db.execute("INSERT OR IGNORE INTO detection_watchlist VALUES (?)", (resolved_value,))
            return f"Watching IP {resolved_value}."
        if kind == "ip":
            db.execute("DELETE FROM detection_watchlist WHERE ip=?", (value,))
            close_alert(db, stamp or utc_now(), "watchlist-hit", value)
        result = save_mac_watch(db, resolved_value, snapshot, online)
        return f"Watching MAC {resolved_value} from its last known address." if historical else result


def approve_current(db):
    with db:
        db.execute("BEGIN IMMEDIATE")
        latest = db.execute("""
            SELECT poll_id,status,observed_at FROM history_reads
            WHERE feed='devices' ORDER BY poll_id DESC LIMIT 1
        """).fetchone()
        if not latest or latest[1] != "ok":
            raise SystemExit("Approval requires a successful latest device read. Run a poll first.")
        rows = db.execute("SELECT mac,name,ip FROM history_devices WHERE poll_id=? AND online=1 ORDER BY mac",
                          (latest[0],)).fetchall()
        if not rows:
            raise SystemExit("The latest device read has no online devices to approve.")
        db.executemany("INSERT OR IGNORE INTO approved_devices VALUES (?,?)",
                       ((mac, utc_now()) for mac, _, _ in rows))
        db.execute("INSERT OR IGNORE INTO detection_settings VALUES ('inventory_approved',?)", (utc_now(),))
    print(f"Approved {len(rows)} online devices from snapshot {latest[2]}.")
    for row in rows:
        print(json.dumps(dict(zip(("mac", "name", "ip"), row))))


def review_alert(db, alert_id, verdict, *, stamp=None):
    if not alert_id.isascii() or not alert_id.isdecimal() or len(alert_id) > 18 or verdict not in ("real", "false-alarm"):
        raise ValueError("Use a numeric alert ID and a real or false-alarm verdict.")
    with db:
        changed = db.execute("UPDATE detection_alerts SET verdict=?,reviewed_at=? WHERE id=?",
                             (verdict, stamp or utc_now(), int(alert_id))).rowcount
    if not changed:
        raise LookupError("Alert ID not found.")


def configure_or_review(db, args):
    db.executescript(SCHEMA)
    if args.approve_current:
        approve_current(db)
    elif args.watch_add is not None or args.watch_remove is not None:
        try:
            adding = args.watch_add is not None
            kind, value = watch_target(args.watch_add if adding else args.watch_remove)
        except ValueError as error:
            raise SystemExit(str(error)) from error
        print(change_watch(db, kind, value, adding))
    elif args.watch_list:
        _, devices = latest_watch_inventory(db)
        inventory = inventory_claims(devices, online_only=False)
        for row in db.execute("SELECT ip FROM detection_watchlist ORDER BY ip"):
            ip = row[0]
            print(f"{ip} (legacy local watch paused; re-add to link a MAC)" if is_local_address(ipaddress.ip_address(ip), inventory) else ip)
        for row in db.execute("SELECT mac FROM detection_watchlist_mac ORDER BY mac"):
            mac = row[0]
            resolved = db.execute("SELECT observed_at,ips,ambiguous FROM detection_watch_resolution WHERE mac=?", (mac,)).fetchone()
            if resolved is None:
                print(f"MAC {mac}: awaiting complete poll")
            else:
                stamp, ips, ambiguous = resolved
                print(f"MAC {mac}: current IPs {', '.join(json.loads(ips)) or 'unresolved'} (last complete check {stamp})")
                if json.loads(ambiguous):
                    print(f"  Ambiguous IPs: {', '.join(json.loads(ambiguous))}")
    elif getattr(args, "watch_ambiguities", False):
        for poll_id, mac, stamp, ip, owners in db.execute("""
            SELECT poll_id, mac, observed_at, ip, claiming_macs FROM detection_mac_ambiguities
            UNION
            SELECT poll_id, mac, observed_at, ip, claiming_macs FROM detection_watch_ip_conflicts
            ORDER BY poll_id DESC, mac LIMIT 100
        """):
            print(json.dumps({"poll_id": poll_id, "mac": mac, "time": stamp, "ip": ip,
                              "claiming_macs": json.loads(owners)}))
    elif getattr(args, "watch_history", False):
        for poll_id, mac, stamp, before, after in db.execute("""
            SELECT poll_id, mac, observed_at, previous_ips, current_ips
            FROM detection_watch_changes ORDER BY poll_id DESC, mac LIMIT 100
        """):
            print(json.dumps({"poll_id": poll_id, "mac": mac, "time": stamp,
                              "previous_ips": json.loads(before), "current_ips": json.loads(after)}))
    elif args.alerts:
        for row in db.execute("SELECT id,observed_at,rule,subject,device,evidence,closed_at,verdict FROM detection_alerts ORDER BY id DESC"):
            item = dict(zip(("id", "time", "rule", "subject", "device", "evidence", "closed", "verdict"), row))
            item["evidence"] = json.loads(item["evidence"])
            print(json.dumps(item))
    elif args.verdict:
        alert_id, verdict = args.verdict
        try:
            review_alert(db, alert_id, verdict)
        except ValueError as error:
            raise SystemExit("Use --verdict ALERT_ID real or --verdict ALERT_ID false-alarm.") from error
        except LookupError as error:
            raise SystemExit(str(error)) from error
        print(f"Alert {alert_id} marked {verdict}.")
