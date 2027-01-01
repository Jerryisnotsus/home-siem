"""Read-only BGW320 history collection. No router configuration writes."""

import argparse
import asyncio
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from getpass import getpass
import ipaddress
import math
from pathlib import Path
import re
import sqlite3
import threading
from time import monotonic

import siem_detections
import siem_firewall
import siem_re550
import siem_workbench


SCHEMA = """
CREATE TABLE IF NOT EXISTS history_polls (
    id INTEGER PRIMARY KEY, started_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS history_poll_time ON history_polls(started_at);
CREATE TABLE IF NOT EXISTS history_reads (
    poll_id INTEGER REFERENCES history_polls(id) ON DELETE CASCADE,
    feed TEXT NOT NULL, observed_at TEXT NOT NULL, status TEXT NOT NULL,
    row_count INTEGER, reason TEXT, PRIMARY KEY (poll_id, feed)
);
CREATE TABLE IF NOT EXISTS history_devices (
    poll_id INTEGER NOT NULL REFERENCES history_polls(id) ON DELETE CASCADE,
    observed_at TEXT NOT NULL, mac TEXT NOT NULL, name TEXT, ip TEXT,
    online INTEGER NOT NULL, PRIMARY KEY (poll_id, mac)
);
CREATE TABLE IF NOT EXISTS history_connections (
    id INTEGER PRIMARY KEY, poll_id INTEGER NOT NULL REFERENCES history_polls(id) ON DELETE CASCADE,
    observed_at TEXT NOT NULL, source_ip TEXT NOT NULL, source_port INTEGER,
    destination_ip TEXT NOT NULL, destination_port INTEGER, protocol TEXT NOT NULL, state TEXT
);
CREATE TABLE IF NOT EXISTS history_device_addresses (
    poll_id INTEGER NOT NULL, mac TEXT NOT NULL, ip TEXT NOT NULL,
    PRIMARY KEY (poll_id, mac, ip),
    FOREIGN KEY (poll_id, mac) REFERENCES history_devices(poll_id, mac) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS history_connections_poll ON history_connections(poll_id);
CREATE INDEX IF NOT EXISTS history_connections_time ON history_connections(observed_at, id);
CREATE INDEX IF NOT EXISTS history_devices_time ON history_devices(observed_at DESC, poll_id DESC, mac);
CREATE INDEX IF NOT EXISTS history_devices_mac ON history_devices(mac, poll_id);
CREATE INDEX IF NOT EXISTS history_read_latest ON history_reads(feed, poll_id);
CREATE INDEX IF NOT EXISTS history_read_success ON history_reads(feed, poll_id) WHERE status='ok';
"""


class IncompleteRead(ValueError):
    """The page did not establish a complete snapshot."""


class PollLockUnavailable(SystemExit):
    """The process could not take ownership of the requested lock."""


@contextmanager
def poll_lock(path):
    # The OS releases the lock if the process exits. Keep the file itself in place.
    import os
    try:
        file = path.open("a+b")
    except OSError as error:
        raise PollLockUnavailable("The history lock could not be opened.") from error
    with file:
        if file.tell() == 0:
            file.write(b"\0")
            file.flush()
        file.seek(0)
        if os.name == "nt":
            import msvcrt
            acquire = lambda: msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            acquire = lambda: fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            acquire()
        except OSError as error:
            raise PollLockUnavailable("A history poller is already running, or its lock is unavailable.") from error
        yield


def device_rows(page):
    from att_gateway.parser import parse_device_list
    from home_siem import authenticated_gateway_page, normalize_mac

    soup = authenticated_gateway_page(page)
    table = soup.find("table", class_="table100")
    if table is None:
        raise IncompleteRead("Device table is missing.")
    labels = [th.get_text(strip=True).lower() for th in table.select('th[scope="row"]')]
    mac_labels = sum("mac address" in label for label in labels)
    statuses = sum("status" in label for label in labels)
    devices = parse_device_list(page).devices
    if not devices or len(devices) != mac_labels or statuses != mac_labels:
        raise IncompleteRead("Device table is empty or incomplete.")
    # The BGW320 lists IPv6 addresses in repeated rows within each device block.
    # Retain the existing parser for identity/status and collect those addresses.
    reported = {}
    block = {}
    addresses = set()
    for tr in table.find_all("tr"):
        if tr.find("hr"):
            if "mac" in block:
                reported[block["mac"]] = addresses
            block, addresses = {}, set()
            continue
        th, td = tr.find("th", scope="row"), tr.find("td", class_="col2")
        if th is None or td is None:
            continue
        label = th.get_text(strip=True).lower()
        if label == "mac address":
            block["mac"] = normalize_mac(td.get_text(strip=True))
        elif label in ("ipv4 address / name", "ipv6 address"):
            value = td.get_text(" ", strip=True).split(" / ", 1)[0]
            try:
                addresses.add(str(ipaddress.ip_address(value)))
            except ValueError:
                if label == "ipv6 address" and value:
                    raise IncompleteRead("Device inventory contains an unrecognized IPv6 address.")
    if "mac" in block:
        reported[block["mac"]] = addresses
    rows = []
    seen = set()
    for device in devices:
        mac = normalize_mac(device.mac_address)
        if not re.fullmatch(r"[0-9a-f]{12}", mac) or mac in seen or device.status not in ("on", "off"):
            raise IncompleteRead("Device record has a missing, duplicate or unknown identity/status.")
        ips = reported.get(mac, set())
        if device.ip_address:
            try:
                ips.add(str(ipaddress.ip_address(device.ip_address)))
            except ValueError:
                pass
        primary = next((ip for ip in sorted(ips) if ":" not in ip), device.ip_address)
        rows.append((mac, device.name, primary, int(device.status == "on"), tuple(sorted(ips))))
        seen.add(mac)
    return rows


def connection_rows(page):
    from home_siem import authenticated_gateway_page, parse_bgw_nat_rows

    soup = authenticated_gateway_page(page)
    headings = {"protocol", "source address", "source port", "destination address", "destination port"}
    connections = []
    found = False
    reported_count = None
    for table in soup.find_all("table"):
        header = None
        for row in table.find_all("tr"):
            if row.find_parent("table") is not table:
                continue
            cells = [cell.get_text(" ", strip=True) for cell in row.find_all(("td", "th"), recursive=False)]
            if not any(cells):
                continue
            if len(cells) == 2 and cells[0].lower() == "total sessions in use":
                count = cells[1].replace(",", "")
                if not count.isdecimal():
                    raise IncompleteRead("Invalid NAT session count.")
                reported_count = int(count)
            if headings.issubset(cell.casefold() for cell in cells):
                header = cells
                found = True
                continue
            if header is None:
                continue
            if len(cells) != len(header) or not cells[[h.casefold() for h in header].index("protocol")]:
                raise IncompleteRead("NAT table contains an incomplete row.")
            parsed = parse_bgw_nat_rows([header, cells])
            if len(parsed) != 1:
                raise IncompleteRead("NAT table contains an unrecognized row.")
            entry = parsed[0]
            columns = dict(zip((h.casefold() for h in header), cells))
            connections.append((entry["source_ip"], entry["source_port"] if columns["source port"] else None,
                                entry["destination_ip"], entry["destination_port"] if columns["destination port"] else None,
                                entry["protocol"], entry["state"] or None))
    if not found or not connections or (reported_count is not None and reported_count != len(connections)):
        raise IncompleteRead("NAT table is empty, unrecognized, or disagrees with its reported count.")
    return connections


class GatewayReader:
    def __init__(self, host, code):
        self.host, self.code = host, code
        self.public = self.protected = None

    async def raw_gateway_page(self, endpoint, protected=False, parse=lambda page: page):
        from home_siem import create_gateway_client

        if not protected:
            if self.public is None:
                self.public = create_gateway_client(self.host, None)
            return parse(await self.public.get_raw_page(endpoint))
        if not self.code:
            raise IncompleteRead("Gateway access code unavailable.")
        if self.protected is None:
            self.protected = create_gateway_client(self.host, self.code)
        try:
            return parse(await self.protected.get_raw_page(endpoint, require_auth=True))
        except (Exception, asyncio.CancelledError):
            # Discard the expired or failed session; the next eligible read logs in again.
            client, self.protected = self.protected, None
            await client.close()
            raise

    async def devices(self):
        return device_rows(await self.raw_gateway_page("devices"))

    async def connections(self):
        return await self.raw_gateway_page("nattable", protected=True, parse=connection_rows)

    async def firewall(self):
        page = await self.raw_gateway_page("logs")
        try:
            return siem_firewall.firewall_rows(page)
        except ValueError as error:
            raise IncompleteRead(str(error)) from error

    async def read_firewall_config(self, feed, endpoint, protected=False):
        try:
            return await self.raw_gateway_page(endpoint, protected, parse=lambda page: siem_firewall.firewall_config(feed, page))
        except ValueError as error:
            raise IncompleteRead(str(error)) from error

    async def firewall_status(self):
        return await self.read_firewall_config("firewall_status", "firewall")

    async def firewall_advanced(self):
        return await self.read_firewall_config("firewall_advanced", "firewall_advanced", protected=True)

    async def close(self):
        for client in (self.public, self.protected):
            if client is not None:
                await client.close()


class HistoryPoller:
    def __init__(self, db, reader, interval=60, timeout=40, clock=lambda: datetime.now(timezone.utc),
                 *, baseline_days=3, spike_factor=3.0, spike_min=20, firewall_timeout=None, sealed=None):
        self.db, self.reader, self.interval, self.timeout, self.clock = db, reader, interval, timeout, clock
        self.failures = {"devices": 0, "connections": 0}
        self.timeouts = dict.fromkeys(self.failures, timeout)
        if firewall_timeout is not None:
            self.failures.update(dict.fromkeys(siem_firewall.FEEDS, 0))
            self.timeouts.update(dict.fromkeys(siem_firewall.FEEDS, firewall_timeout))
        self.retry_at = {}
        self.detection_options = (baseline_days, spike_factor, spike_min)
        self.sealed = sealed
        if sealed is None:
            init_history(db)

    async def cycle(self):
        started = self.clock()
        reads = {}
        for feed in self.failures:
            rows, reason = None, None
            if feed in self.retry_at and self.clock() < self.retry_at[feed]:
                reason = "Backoff after an earlier failed read."
            else:
                try:
                    rows = await asyncio.wait_for(getattr(self.reader, feed)(), self.timeouts[feed])
                    if rows is None or (not rows and feed != "firewall"):
                        raise IncompleteRead("No complete records were returned.")
                except Exception as error:
                    rows = None
                    reason = str(error) if isinstance(error, IncompleteRead) else type(error).__name__
                    self.failures[feed] += 1
                    delay = min(max(900, self.interval), self.interval * 2 ** min(self.failures[feed], 10))
                    self.retry_at[feed] = self.clock() + timedelta(seconds=delay)
                else:
                    self.failures[feed] = 0
                    self.retry_at.pop(feed, None)
            reads[feed] = (self.clock().isoformat(), rows, reason)
        cutoff = (self.clock() - timedelta(days=30)).isoformat()
        if self.sealed is None:
            save_snapshot(self.db, started.isoformat(), reads, self.detection_options, cutoff)
        else:
            self.sealed.append_snapshot(started.isoformat(), reads, self.detection_options, cutoff)
        return reads


def init_history(db):
    db.execute("PRAGMA foreign_keys=ON")
    db.executescript(SCHEMA)
    db.executescript(siem_detections.SCHEMA)
    db.executescript(siem_firewall.SCHEMA)
    db.executescript(siem_workbench.SCHEMA)
    db.executescript(siem_re550.SCHEMA)


def save_snapshot(db, started, reads, detection_options, cutoff, trusted_policy=False):
    with db:
        poll_id = db.execute("INSERT INTO history_polls(started_at) VALUES (?)", (started,)).lastrowid
        for feed, (stamp, rows, reason) in reads.items():
            db.execute("INSERT INTO history_reads VALUES (?,?,?,?,?,?)",
                       (poll_id, feed, stamp, "gap" if rows is None else "ok",
                        None if rows is None else len(rows), reason))
            if rows is None:
                continue
            if feed == "firewall":
                siem_firewall.save_events(db, stamp, rows)
                continue
            if feed in siem_firewall.CONFIG_FEEDS:
                siem_firewall.save_config(db, poll_id, feed, stamp, rows)
                continue
            if feed == "devices":
                db.executemany("INSERT INTO history_devices VALUES (?,?,?,?,?,?)",
                               ((poll_id, stamp, *row[:4]) for row in rows))
                db.executemany("INSERT INTO history_device_addresses VALUES (?,?,?)",
                               ((poll_id, row[0], ip) for row in rows if len(row) > 4 for ip in row[4]))
            elif feed == "connections":
                rows = [tuple(row) for row in rows]
                reads[feed] = (stamp, rows, reason)
                db.executemany("""INSERT INTO history_connections
                    (poll_id,observed_at,source_ip,source_port,destination_ip,destination_port,protocol,state)
                    VALUES (?,?,?,?,?,?,?,?)""", ((poll_id, stamp, *row) for row in rows))
            else:
                raise ValueError("Unrecognized gateway feed.")
        siem_detections.detect(db, poll_id, reads, *detection_options, trusted_policy=trusted_policy)
        db.execute("DELETE FROM history_polls WHERE started_at < ?", (cutoff,))
        db.execute("DELETE FROM firewall_events WHERE event_at < ?", (cutoff,))


async def run(db, reader, args, sealed=None, on_snapshot=None, interval_changed=None):
    try:
        poller = HistoryPoller(db, reader, args.interval, args.timeout,
                               baseline_days=args.baseline_days, spike_factor=args.spike_factor,
                               spike_min=args.spike_min, firewall_timeout=args.firewall_timeout, sealed=sealed)
        while True:
            started = monotonic()
            poller.interval = args.interval
            reads = await poller.cycle()
            for feed, (stamp, rows, reason) in reads.items():
                if sealed is None:
                    print(f"{stamp} {feed}: {f'{len(rows)} records' if rows is not None else 'gap - ' + reason}", flush=True)
            if on_snapshot is not None and not on_snapshot(reads):
                return
            if args.once:
                return
            if interval_changed is None:
                elapsed = monotonic() - started
                # If a cycle overruns, wait until the next scheduled slot.
                await asyncio.sleep(args.interval - elapsed % args.interval)
            else:
                interval_changed.clear()
                interval = args.interval
                delay = interval - (monotonic() - started) % interval
                while True:
                    try:
                        await asyncio.wait_for(interval_changed.wait(), delay)
                    except TimeoutError:
                        break
                    interval_changed.clear()
                    delay = max(0, started + args.interval - monotonic())
    finally:
        await reader.close()


class DashboardPoller:
    """Run the sealed history poller after the local dashboard receives a code."""

    def __init__(self, vault, lock_path, args, *, db_path=None):
        self.vault, self.lock_path, self.args = vault, lock_path, args
        self.db_path = db_path
        if vault is None and db_path is None:
            raise ValueError("A history database is required.")
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.worker = self.loop = self.task = self.interval_changed = None
        self.status = ("waiting", "")

    def start(self, code):
        if not code or len(code) > 128 or not code.isprintable():
            raise ValueError("Enter your BGW320 Device Access Code.")
        with self.lock:
            if self.stop.is_set() or self.worker is not None and self.worker.is_alive():
                return
            self.status = ("starting", "Checking gateway access and saving the first encrypted snapshot.")
            self.worker = threading.Thread(target=self.work, args=(code,), daemon=True)
            self.worker.start()

    def work(self, code):
        result = ("waiting", "")
        try:
            with poll_lock(self.lock_path):
                asyncio.run(self.collect(code))
                if not self.stop.is_set():
                    result = ("error", "Could not read protected connections. Check the access code and gateway connection, then try again.")
        except SystemExit:
            result = ("error", "Another history poller is already running. Stop it and try again.")
        except asyncio.CancelledError:
            pass
        except Exception:
            result = ("error", "Polling stopped. Check the gateway and vault, then try again.")
        finally:
            if result[0] == "error" and self.status[0] != "running":
                self.audit("Gateway Sign-In Attempt", "Unverified")
            with self.lock:
                self.loop = self.task = self.interval_changed = None
                self.status = result
                self.worker = None

    def audit(self, action, details):
        try:
            if self.vault is None:
                with closing(sqlite3.connect(self.db_path, timeout=10)) as db, db:
                    siem_workbench.audit(db, datetime.now(timezone.utc).isoformat(), action, details)
            else:
                self.vault.append_audit(action, details)
        except (OSError, sqlite3.Error):
            # A temporarily unavailable vault must not stop gateway polling.
            pass

    async def collect(self, code):
        with self.lock:
            self.loop, self.task = asyncio.get_running_loop(), asyncio.current_task()
            self.interval_changed = asyncio.Event()
        if self.stop.is_set():
            return
        reader = GatewayReader(self.args.gateway, code)
        try:
            if self.vault is None:
                with closing(sqlite3.connect(self.db_path, timeout=10)) as db:
                    await run(db, reader, self.args, on_snapshot=self.first_snapshot, interval_changed=self.interval_changed)
            else:
                await run(None, reader, self.args, sealed=self.vault, on_snapshot=self.first_snapshot,
                          interval_changed=self.interval_changed)
        finally:
            reader.code = None

    def first_snapshot(self, reads):
        with self.lock:
            if self.status[0] == "running":
                return True
            if reads["connections"][1] is None:
                return False
            self.audit("Gateway Sign-In Attempt", "Verified")
            self.status = ("running", "")
            return True

    def set_interval(self, seconds):
        with self.lock:
            self.args.interval = seconds
            if self.loop is not None and self.interval_changed is not None:
                try:
                    self.loop.call_soon_threadsafe(self.interval_changed.set)
                except RuntimeError:
                    pass

    def close(self):
        self.stop.set()
        with self.lock:
            worker = self.worker
            if self.loop is not None and self.task is not None:
                try:
                    self.loop.call_soon_threadsafe(self.task.cancel)
                except RuntimeError:
                    pass
        if worker is not None:
            worker.join()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway", default="192.168.1.254")
    parser.add_argument("--interval", default=60, type=int, help="Seconds between poll slots")
    parser.add_argument("--timeout", default=40, type=int, help="Maximum seconds per feed, including authentication")
    parser.add_argument("--firewall-timeout", default=12, type=int, help="Maximum seconds per firewall read")
    parser.add_argument("--baseline-days", type=int, default=3)
    parser.add_argument("--spike-factor", type=float, default=3.0)
    parser.add_argument("--spike-min", type=int, default=20)
    parser.add_argument("--sealed", type=Path, metavar="VAULT_DB", help="Save encrypted snapshots to an initialized vault")
    commands = parser.add_mutually_exclusive_group()
    commands.add_argument("--once", action="store_true")
    commands.add_argument("--status", action="store_true", help="Print the latest results and last success per feed")
    commands.add_argument("--approve-current", action="store_true", help="Approve all online devices in the latest successful inventory")
    commands.add_argument("--watch-add", metavar="IP_OR_MAC")
    commands.add_argument("--watch-remove", metavar="IP_OR_MAC")
    commands.add_argument("--watch-list", action="store_true")
    commands.add_argument("--watch-ambiguities", action="store_true", help="Show recent ambiguous IP claims for watched MACs")
    commands.add_argument("--watch-history", action="store_true", help="Show address changes for device watches")
    commands.add_argument("--alerts", action="store_true", help="Print alerts and their verdicts")
    commands.add_argument("--verdict", nargs=2, metavar=("ID", "VERDICT"))
    args = parser.parse_args(argv)
    if min(args.interval, args.timeout, args.firewall_timeout) < 1:
        parser.error("--interval, --timeout and --firewall-timeout must be positive")
    if not 3 <= args.baseline_days <= 28 or not math.isfinite(args.spike_factor) or args.spike_factor <= 1 or args.spike_min < 1:
        parser.error("Use 3–28 baseline days, a finite spike factor above 1, and a positive spike minimum.")
    root = Path(__file__).resolve().parent
    path = root / "att_gateway.db"
    config = root / "siem-local.json"
    if args.sealed is None and config.is_file():
        try:
            storage = json.loads(config.read_text(encoding="utf-8"))
            if storage.get("pending"):
                parser.error("Finish the pending encryption setup in the dashboard before polling.")
            if storage.get("protected"):
                args.sealed = Path(storage["protected"]["vault"])
        except (OSError, ValueError, KeyError, TypeError):
            parser.error("Local SIEM storage settings could not be read.")
    if args.sealed is not None:
        from siem_sealed import Vault
        if any((args.status, args.approve_current, args.watch_add is not None, args.watch_remove is not None,
                args.watch_list, args.watch_ambiguities, args.watch_history, args.alerts, args.verdict)):
            parser.error("Use the unlocked dashboard to view or change sealed history.")
        vault = Vault(args.sealed)
        with poll_lock(root / "siem-history.lock"):
            code = getpass("BGW320 Device Access Code (Enter to skip protected access): ")
            asyncio.run(run(None, GatewayReader(args.gateway, code), args, sealed=vault))
        return
    if (args.approve_current or args.watch_add is not None or args.watch_remove is not None
            or args.watch_list or args.watch_ambiguities or args.watch_history or args.alerts or args.verdict):
        with closing(sqlite3.connect(path, timeout=15)) as db:
            db.executescript(SCHEMA)
            siem_detections.configure_or_review(db, args)
        return
    if args.status:
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE name='history_reads'").fetchone():
                print("No Step 1 history yet.")
                return
            for feed in ("devices", "connections", *siem_firewall.FEEDS):
                latest = db.execute("SELECT observed_at,status,row_count,reason FROM history_reads WHERE feed=? ORDER BY poll_id DESC LIMIT 1", (feed,)).fetchone()
                success = db.execute("SELECT max(observed_at) FROM history_reads WHERE feed=? AND status='ok'", (feed,)).fetchone()[0]
                print(f"{feed}: latest {latest}; last successful read: {success or 'none'}")
        return
    with poll_lock(root / "siem-history.lock"):
        code = getpass("BGW320 Device Access Code (Enter to skip protected access): ")
        with closing(sqlite3.connect(path, timeout=15)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            asyncio.run(run(db, GatewayReader(args.gateway, code), args))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nHistory poller stopped.")
