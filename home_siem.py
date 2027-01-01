"""Local AT&T home SIEM. Run: python home_siem.py --help."""

import argparse
import asyncio
import csv
import errno
import hashlib
import hmac
import html
import io
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from contextlib import closing, nullcontext
from dataclasses import asdict, is_dataclass
from datetime import date, datetime, timezone
from getpass import getpass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer as HTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit
from pathlib import Path

import siem_dashboard
from siem_detections import change_watch, review_alert, watch_target
from siem_ip_organizations import DATABASE_NAME, lookup_organizations, public_ip

ROOT = Path(__file__).resolve().parent
DEFAULT_VAULT = "att_gateway-sealed.db"
DEFAULT_USB_KEY = Path("E:/siem-private.pem")
BRAND = '<div class="brand"><span class="mark" aria-hidden="true"><i></i></span>Home SIEM</div>'
BRAND_ICON = ROOT / "home-siem.ico"
STINGVAULT_MARK = ROOT / "stingvault.png"
DB = ROOT / "att_gateway.db"

FEEDS = {
    "devices": "get_device_list",
    "firewall": "get_firewall_log",
    "broadband": "get_broadband_stats",
    "firewall_status": "get_firewall_status",
    "lan": "get_lan_status",
    "nat": "get_nat_table",
    "mac_filter": "get_mac_filter_config",
    "firewall_advanced": "get_firewall_advanced",
}
FIELDS = {
    "frame": "frame.number",
    "time_epoch": "frame.time_epoch",
    "src_mac": "eth.src",
    "dst_mac": "eth.dst",
    "src_ipv4": "ip.src",
    "dst_ipv4": "ip.dst",
    "src_ipv6": "ipv6.src",
    "dst_ipv6": "ipv6.dst",
    "protocol": "_ws.col.Protocol",
    "tcp_src_port": "tcp.srcport",
    "tcp_dst_port": "tcp.dstport",
    "udp_src_port": "udp.srcport",
    "udp_dst_port": "udp.dstport",
    "length": "frame.len",
    "dns_name": "dns.qry.name",
    "dns_is_response": "dns.flags.response",
    "dns_rcode": "dns.flags.rcode",
    "dns_type": "dns.qry.type",
    "dns_a": "dns.a",
    "dns_aaaa": "dns.aaaa",
    "dns_cname": "dns.cname",
    "tls_server_name": "tls.handshake.extensions_server_name",
    "http_host": "http.host",
    "interface_name": "frame.interface_name",
    "tcp_syn": "tcp.flags.syn",
    "tcp_ack": "tcp.flags.ack",
    "arp_sender_ip": "arp.src.proto_ipv4",
    "arp_sender_mac": "arp.src.hw_mac",
    "arp_target_ip": "arp.dst.proto_ipv4",
    "summary": "_ws.col.Info",
}
# TShark versions represent a false response flag as either 0 or False.
DNS_QUERY = "dns_name != '' AND lower(dns_is_response) IN ('0', 'false')"
HOSTNAME = "COALESCE(NULLIF(json_extract(details,'$.tls_server_name'),''), NULLIF(json_extract(details,'$.http_host'),''), NULLIF(dns_name,''), '')"
PACKET_SOURCE_IP = "COALESCE(NULLIF(src_ip,''),NULLIF(json_extract(details,'$.arp_sender_ip'),''),'')"
PACKET_DESTINATION_IP = "COALESCE(NULLIF(dst_ip,''),NULLIF(json_extract(details,'$.arp_target_ip'),''),'')"
PACKET_FILTER = f"""
    time_epoch >= :since
    AND (:ip = '' OR {PACKET_SOURCE_IP} = :ip OR {PACKET_DESTINATION_IP} = :ip)
    AND (:protocol = '' OR protocol = :protocol COLLATE NOCASE)
    AND (:port = '' OR src_port = CAST(:port AS INTEGER) OR dst_port = CAST(:port AS INTEGER))
    AND (:hostname = '' OR instr(lower({HOSTNAME}),lower(:hostname)) > 0)
    AND (:mac = '' OR lower(replace(replace(src_mac,':',''),'-','')) = :mac
                  OR lower(replace(replace(dst_mac,':',''),'-','')) = :mac)
"""
NAT_SOURCE = """
    SELECT COALESCE(n.collected_at,d.collected_at) AS collected_at,
           CASE WHEN json_array_length(n.payload,'$.entries') > 0 THEN json_extract(n.payload,'$.entries')
                ELSE bgw_nat_entries(d.payload) END AS entries
    FROM (SELECT 1) AS anchor
    LEFT JOIN (SELECT id,collected_at,payload FROM router_samples WHERE feed='nat' ORDER BY id DESC LIMIT 1) AS n ON 1
    LEFT JOIN (SELECT id,collected_at,payload FROM router_samples WHERE feed='nat_diagnostics' ORDER BY id DESC LIMIT 1) AS d
      ON n.id IS NULL OR d.id >= n.id-1
"""
NAT_CONNECTIONS = """
    SELECT collected_at AS sampled_utc,
           json_extract(n.value,'$.source_ip') AS source_ip,
           json_extract(n.value,'$.source_port') AS source_port,
           json_extract(n.value,'$.destination_ip') AS destination_ip,
           json_extract(n.value,'$.destination_port') AS destination_port,
           json_extract(n.value,'$.protocol') AS protocol,
           json_extract(n.value,'$.state') AS state
    FROM (""" + NAT_SOURCE + """) AS s, json_each(s.entries) AS n
"""
CAPTURE_INTERVAL = 3
PACKET_REFRESH_MS = 2000
TIME_WINDOWS = {"5m": (300, "Last 5 minutes"), "15m": (900, "Last 15 minutes"),
                "1h": (3600, "Last hour"), "24h": (86400, "Last 24 hours"), "all": (0, "All captures")}


def now():
    return datetime.now(timezone.utc).isoformat()


def encode(value):
    if is_dataclass(value):
        return asdict(value)
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    raise TypeError(f"Cannot save {type(value).__name__}")


def database():
    db = sqlite3.connect(DB, timeout=15)
    db.create_function("bgw_nat_entries", 1, stored_bgw_nat_entries, deterministic=True)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS router_samples (
            id INTEGER PRIMARY KEY, collected_at TEXT NOT NULL,
            feed TEXT NOT NULL, payload TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS router_feed_idx ON router_samples(feed, id);
        CREATE TABLE IF NOT EXISTS siem_events (
            event_key TEXT PRIMARY KEY, observed_at TEXT NOT NULL,
            category TEXT NOT NULL, payload TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS siem_events_type_idx ON siem_events(category, observed_at);
        CREATE TABLE IF NOT EXISTS siem_devices (
            mac TEXT PRIMARY KEY, first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL, payload TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS siem_packets (
            capture_id TEXT NOT NULL, frame INTEGER NOT NULL, time_epoch REAL NOT NULL,
            src_ip TEXT, dst_ip TEXT, src_mac TEXT, dst_mac TEXT,
            src_port INTEGER, dst_port INTEGER, protocol TEXT, bytes INTEGER,
            dns_name TEXT, dns_is_response TEXT, tcp_attempt INTEGER NOT NULL,
            capture_file TEXT NOT NULL, details TEXT NOT NULL,
            PRIMARY KEY (capture_id, frame)
        );
        CREATE INDEX IF NOT EXISTS siem_packets_time_idx ON siem_packets(time_epoch);
        CREATE TABLE IF NOT EXISTS siem_policy_drafts (
            id INTEGER PRIMARY KEY, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
            target_type TEXT NOT NULL, target TEXT NOT NULL, action TEXT NOT NULL,
            protocol TEXT NOT NULL, port TEXT NOT NULL, note TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS siem_reference_entries (
            id INTEGER PRIMARY KEY, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
            kind TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, note TEXT NOT NULL,
            UNIQUE(kind,key)
        );
        CREATE TABLE IF NOT EXISTS siem_watchlist (
            id INTEGER PRIMARY KEY, created_at TEXT NOT NULL,
            kind TEXT NOT NULL, value TEXT NOT NULL, note TEXT NOT NULL,
            UNIQUE(kind,value)
        );
        CREATE TABLE IF NOT EXISTS siem_capture_sessions (
            session_id TEXT PRIMARY KEY, interface TEXT NOT NULL, interval_seconds INTEGER NOT NULL,
            started_at TEXT NOT NULL, last_batch_at TEXT, ended_at TEXT
        );
    """)
    return db


def encode_json(data):
    return json.dumps(data, default=encode, sort_keys=True)


def add_event(db, category, key, data, timestamp):
    db.execute(
        "INSERT INTO siem_events VALUES (?, ?, ?, ?) ON CONFLICT(event_key) DO NOTHING",
        (f"{category}:{key}", timestamp, category, encode_json(data)),
    )


def save_sample(db, feed, data):
    timestamp = now()
    with db:
        if feed == "devices":
            previous = db.execute(
                "SELECT 1 FROM router_samples WHERE feed = 'devices' LIMIT 1"
            ).fetchone()
            prior_sample = db.execute(
                "SELECT payload FROM router_samples WHERE feed = 'devices' ORDER BY id DESC LIMIT 1"
            ).fetchone()
            prior_devices = json.loads(prior_sample[0]).get("devices", []) if prior_sample else []
            prior_macs = {normalize_mac(item.get("mac_address")) for item in prior_devices}
            baseline = not previous or not db.execute("SELECT 1 FROM siem_devices LIMIT 1").fetchone()
            for device in data["devices"]:
                mac = normalize_mac(device.get("mac_address"))
                if not re.fullmatch(r"[0-9a-f]{12}", mac):
                    continue
                known = db.execute("SELECT 1 FROM siem_devices WHERE mac = ?", (mac,)).fetchone()
                if not known and not baseline and mac not in prior_macs:
                    add_event(db, "new_device", mac, device, timestamp)
                db.execute("""
                    INSERT INTO siem_devices VALUES (?, ?, ?, ?)
                    ON CONFLICT(mac) DO UPDATE SET
                        last_seen = excluded.last_seen, payload = excluded.payload
                """, (mac, timestamp, timestamp, encode_json(device)))
        elif feed == "firewall":
            for entry in data["entries"]:
                stable = {k: v for k, v in entry.items() if k != "entry_number"}
                fingerprint = hashlib.sha256(encode_json(stable).encode()).hexdigest()
                add_event(db, "firewall", fingerprint, stable, timestamp)
        db.execute(
            "INSERT INTO router_samples (collected_at, feed, payload) VALUES (?, ?, ?)",
            (timestamp, feed, encode_json(data)),
        )


def normalize_mac(value):
    return re.sub(r"[:-]", "", str(value or "").lower())


def powershell_json(command):
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
         "[Console]::OutputEncoding = [Text.Encoding]::UTF8; " + command],
        capture_output=True, encoding="utf-8", errors="replace", timeout=15, check=True,
    )
    return json.loads(result.stdout or "[]")


def windows_telemetry(db, logins):
    neighbors = powershell_json(
        "$ErrorActionPreference='Stop'; "
        "$rows=@(Get-NetNeighbor | Select-Object IPAddress,LinkLayerAddress,InterfaceIndex,"
        "@{n='State';e={$_.State.ToString()}}); ConvertTo-Json -InputObject $rows -Compress"
    )
    save_sample(db, "local_neighbors", neighbors)
    try:
        dns_cache = powershell_json(
            "$ErrorActionPreference='Stop'; "
            "$rows=@(Get-DnsClientCache | Select-Object Entry,Name,Type,Data,TimeToLive,Status); "
            "ConvertTo-Json -InputObject $rows -Compress"
        )
        save_sample(db, "local_dns_cache", dns_cache)
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        print(f"Windows DNS cache: {error}", flush=True)
    if not logins:
        return
    events = powershell_json(r"""
        $events = Get-WinEvent -FilterHashtable @{
            LogName='Security'; Id=4624,4625; StartTime=(Get-Date).AddMinutes(-15)
        } -MaxEvents 200 -ErrorVariable logError -ErrorAction SilentlyContinue
        if ($logError | Where-Object { $_.FullyQualifiedErrorId -notlike "NoMatchingEventsFound*" }) {
            [Console]::Error.WriteLine("Could not read the Windows Security log. Run in an elevated PowerShell window.")
            exit 1
        }
        $rows = @(foreach ($event in $events) {
            $xml = [xml]$event.ToXml()
            $fields = @{}
            foreach ($item in $xml.Event.EventData.Data) { $fields[$item.Name] = $item.'#text' }
            [pscustomobject]@{
                id=$event.Id; record=$event.RecordId; computer=$event.MachineName
                time=$event.TimeCreated.ToUniversalTime().ToString('o')
                account=$fields['TargetUserName']; ip=$fields['IpAddress']
                port=$fields['IpPort']; logon_type=$fields['LogonType']; status=$fields['Status']
            }
        })
        ConvertTo-Json -InputObject $rows -Compress
    """)
    with db:
        for event in events:
            category = "login_success" if event["id"] == 4624 else "login_failure"
            key = f"{event['computer']}:{event['record']}:{event['time']}"
            add_event(db, category, key, event, now())
    print(f"Windows login records in recent window: {len(events)}", flush=True)


class GatewayAccessError(RuntimeError):
    pass


async def bgw_login(client):
    """Authenticate on BGW firmware that uses a legacy SessionID cookie."""
    from att_gateway.parser import extract_nonce
    from bs4 import BeautifulSoup

    session = await client._get_session()
    base = client.base_url.rstrip("/")

    async def request(path, method="GET", data=None):
        headers = {"Referer": base + path, "Origin": base} if method == "POST" else None
        async with session.request(method, base + path, data=data, headers=headers, allow_redirects=False) as response:
            # BGW320 firmware returns an RFC 2965 Discard attribute that Python's
            # cookie parser may reject. Keep the router's issued cookie in memory.
            for header in response.headers.getall("Set-Cookie", []):
                name, _, value = header.split(";", 1)[0].partition("=")
                value = value.strip('"')
                if name == "SessionID" and re.fullmatch(r"[A-Za-z0-9_-]{16,128}", value):
                    session.cookie_jar.update_cookies({name: value}, response_url=response.url)
            return response.status, await response.text(errors="replace")

    await request("/cgi-bin/packetfilter.ha")
    status, login_page = await request("/cgi-bin/login.ha")
    nonce = extract_nonce(login_page)
    soup = BeautifulSoup(login_page, "html.parser")
    form = soup.find("form", action=re.compile(r"/login\.ha(?:\?|$)", re.I))
    fields = {element.get("name") for element in form.select("input")} if form else set()
    if status != 200 or not nonce or not {"nonce", "password", "hashpassword", "Continue"} <= fields:
        raise GatewayAccessError("The BGW320 did not supply a usable login challenge. Check gateway reachability.")
    data = {"nonce": nonce, "password": "*" * len(client.password),
            "hashpassword": hashlib.md5((client.password + nonce).encode()).hexdigest(), "Continue": "Continue"}
    status, _ = await request("/cgi-bin/login.ha", "POST", data)
    if status >= 400:
        raise GatewayAccessError("The BGW320 rejected the authentication request.")
    # Do not follow the redirect to home.ha; that page can hang on this model.
    status, protected = await request("/cgi-bin/packetfilter.ha")
    if status != 200:
        raise GatewayAccessError("The protected packet-filter page could not be retrieved.")
    try:
        packet_filter_snapshot(protected)
    except ValueError as error:
        raise GatewayAccessError("The Device Access Code could not be verified on the protected gateway page.") from error
    client._authenticated = True
    return True


def create_gateway_client(host, password):
    from att_gateway import ATTGatewayClient

    if not password:
        return ATTGatewayClient(host=host, password=password)

    class BGWGatewayClient(ATTGatewayClient):
        async def authenticate(self):
            return await bgw_login(self)

    return BGWGatewayClient(host=host, password=password, timeout=8, retries=1)


class DashboardGatewayAdmin:
    """One optional authenticated gateway session kept in the dashboard process."""

    def __init__(self, host):
        self.host = host
        self.lock = threading.Lock()
        self.thread = None
        self.loop = None
        self.task = None
        self.ready = threading.Event()
        self.stopping = threading.Event()
        self.status = "Access code required"

    def connect(self, access_code):
        if not access_code:
            raise ValueError("Enter the gateway's Device Access Code.")
        with self.lock:
            if self.thread is not None and self.thread.is_alive():
                return "A gateway session is already active or being verified."
            self.ready.clear()
            self.stopping.clear()
            self.status = "Verifying gateway access"
            self.thread = threading.Thread(target=self._run, args=(access_code,), name="Gateway admin", daemon=True)
            self.thread.start()
        if not self.ready.wait(40):
            return "Gateway verification is still running. Refresh the ACL page to check status."
        with self.lock:
            return self.status

    def disconnect(self):
        self.stopping.set()
        with self.lock:
            thread, loop, task = self.thread, self.loop, self.task
            if loop is not None and task is not None:
                try:
                    loop.call_soon_threadsafe(task.cancel)
                except RuntimeError:
                    pass
        if thread is not None and thread.is_alive():
            thread.join(timeout=20)
        with self.lock:
            self.status = "Gateway management is disconnecting" if thread is not None and thread.is_alive() else "Gateway management disconnected"
        return self.status

    def _run(self, access_code):
        loop = asyncio.new_event_loop()
        task = loop.create_task(self._collect(access_code))
        with self.lock:
            self.loop, self.task = loop, task
        if self.stopping.is_set():
            task.cancel()
        try:
            loop.run_until_complete(task)
        except asyncio.CancelledError:
            pass
        except Exception as error:
            with self.lock:
                self.status = f"Gateway access could not be verified ({type(error).__name__}). Check the code and try again."
        finally:
            self.ready.set()
            loop.run_until_complete(loop.shutdown_asyncgens())
            loop.close()
            with self.lock:
                self.loop = self.task = None
                if self.stopping.is_set():
                    self.status = "Gateway management disconnected"

    async def _collect(self, access_code):
        async with create_gateway_client(self.host, access_code) as gateway:
            with closing(database()) as db:
                while True:
                    page = await asyncio.wait_for(gateway.get_raw_page("packetfilter", require_auth=True), timeout=35)
                    save_sample(db, "packet_filter", packet_filter_snapshot(page))
                    with self.lock:
                        self.status = "Gateway access verified · collecting protected data"
                    self.ready.set()
                    for feed in ("nat", "mac_filter", "firewall_advanced"):
                        try:
                            if feed == "nat":
                                await read_gateway_nat(db, gateway)
                            else:
                                data = await asyncio.wait_for(getattr(gateway, FEEDS[feed])(), timeout=10)
                                save_sample(db, feed, json.loads(encode_json(data)))
                        except Exception as error:
                            print(f"{feed}: {type(error).__name__}", flush=True)
                    await asyncio.sleep(30)


async def poll(args, password=None, on_verified=None):
    gateway_admin = getattr(args, "gateway_admin", False)
    auth_pending = args.nat or gateway_admin
    if auth_pending and password is None:
        password = getpass("AT&T Device Access Code: ")
    if auth_pending and not password:
        raise GatewayAccessError("A Device Access Code is required for authenticated gateway mode.")
    if auth_pending:
        print("Verifying AT&T gateway access…", flush=True)
    requires_auth = auth_pending
    # Reuse the authenticated HTTP session throughout polling rather than opening
    # a new gateway login session every 30 seconds.
    async with create_gateway_client(args.gateway, password) as gateway:
        with closing(database()) as db:
            while True:
                protected_available = False
                if requires_auth:
                    try:
                        endpoint = "packetfilter" if gateway_admin else "nattable"
                        page = await asyncio.wait_for(gateway.get_raw_page(endpoint, require_auth=True), timeout=35 if auth_pending else 10)
                        if gateway_admin:
                            save_sample(db, "packet_filter", packet_filter_snapshot(page))
                            print(f"{now()} packet_filter: saved", flush=True)
                        else:
                            soup = authenticated_gateway_page(page)
                            if not re.search(r"\bNAT\s+Table\b", soup.get_text(" ", strip=True), re.I):
                                raise ValueError("The protected NAT table page could not be verified.")
                        protected_available = True
                    except Exception as error:
                        if auth_pending:
                            detail = str(error) if isinstance(error, GatewayAccessError) else type(error).__name__
                            raise GatewayAccessError(
                                f"Gateway access could not be verified: {detail}. "
                                "Check the Device Access Code and gateway connectivity, then try again."
                            ) from error
                        print(f"Protected gateway data unavailable ({type(error).__name__}); regular monitoring continues.", flush=True)
                if auth_pending:
                    auth_pending = False
                    print("AT&T Device Access Code verified against the protected gateway page.", flush=True)
                    if on_verified is not None:
                        on_verified()
                for feed, method in FEEDS.items():
                    if feed == "nat" and not protected_available:
                        continue
                    if feed in ("mac_filter", "firewall_advanced") and not (gateway_admin and protected_available):
                        continue
                    try:
                        if feed == "nat":
                            await read_gateway_nat(db, gateway)
                        else:
                            result = await asyncio.wait_for(getattr(gateway, method)(), timeout=10)
                            save_sample(db, feed, json.loads(encode_json(result)))
                        print(f"{now()} {feed}: saved", flush=True)
                    except Exception as error:
                        print(f"{feed}: {type(error).__name__}: {error}", flush=True)
                if os.name == "nt":
                    try:
                        await asyncio.to_thread(read_windows_on_own_connection, args.windows_logins)
                    except (OSError, subprocess.SubprocessError, ValueError) as error:
                        print(f"Windows telemetry: {error}", flush=True)
                if args.once:
                    return
                await asyncio.sleep(30)


def read_windows_on_own_connection(logins):
    with closing(database()) as db:
        windows_telemetry(db, logins)


def authenticated_gateway_page(page):
    from bs4 import BeautifulSoup

    soup = BeautifulSoup(page, "html.parser")
    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    if ("login" in title.lower() or soup.find("input", {"type": "password"})
            or soup.find("form", action=re.compile(r"/login\.ha(?:\?|$)", re.I))):
        raise ValueError("The gateway returned a login page instead of the protected settings page.")
    return soup


def packet_filter_snapshot(page):
    soup = authenticated_gateway_page(page)
    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    if not (re.search(r"\bpacket\s+filter\b", title, re.I)
            or soup.find("form", action=re.compile(r"packetfilter\.ha(?:\?|$)", re.I))
            or re.search(r"\b(?:add\s+drop\s+rule|drop\s+packets?\s+that\s+match)\b", soup.get_text(" ", strip=True), re.I)):
        raise ValueError("The gateway did not return a recognizable packet-filter page.")
    forms = []
    for form in soup.find_all("form"):
        controls = []
        for field in form.select("input, select, button"):
            kind = field.get("type", field.name)
            control = {"name": field.get("name", ""), "type": kind,
                       "disabled": field.has_attr("disabled"), "readonly": field.has_attr("readonly")}
            field_id = field.get("id")
            label = soup.find("label", {"for": field_id}) if field_id else None
            if label:
                control["label"] = label.get_text(" ", strip=True)
            if kind in ("submit", "button"):
                control["label"] = field.get("value", "") or field.get_text(" ", strip=True)
            elif field.name == "select":
                control["choices"] = [{"label": option.get_text(" ", strip=True), "selected": option.has_attr("selected")} for option in field.select("option")]
            controls.append(control)
        # Keep form structure and labels only, discarding nonce values, passwords and session tokens.
        forms.append({"action": urlsplit(form.get("action", "")).path, "controls": controls})
    rules = []
    for row in soup.select("tr, li, p"):
        description = row.get_text(" ", strip=True)
        if re.search(r"\b(?:drop|pass)\s+packets?\s+that\s+match\b", description, re.I) and description not in rules:
            rules.append(description[:1000])
    return {"rules": rules, "forms": forms, "title": title}


def parse_bgw_nat_rows(rows):
    required = ("protocol", "source address", "source port", "destination address", "destination port")
    columns = {}
    entries = []
    for cells in rows:
        labels = [cell.casefold() for cell in cells]
        if all(label in labels for label in required):
            columns = {label: index for index, label in enumerate(labels)}
            continue
        if not columns:
            continue
        try:
            def cell(label):
                return cells[columns[label]]
            source = str(ipaddress.ip_address(cell("source address")))
            destination = str(ipaddress.ip_address(cell("destination address")))
            ports = [int(cell(label) or 0) for label in ("source port", "destination port")]
            if not all(0 <= port <= 65535 for port in ports):
                continue
            entries.append(dict(source_ip=source, destination_ip=destination, source_port=ports[0],
                                destination_port=ports[1], protocol=cell("protocol"),
                                state=cell("tcp state") if "tcp state" in columns else ""))
        except (IndexError, ValueError):
            continue
    return entries


def stored_bgw_nat_entries(payload):
    if not payload:
        return "[]"
    tables = {}
    for row in json.loads(payload).get("rows", []):
        tables.setdefault(row["table"], []).append(row["row"].split(" | "))
    return json.dumps([entry for rows in tables.values() for entry in parse_bgw_nat_rows(rows)])


async def read_gateway_nat(db, gateway):
    from att_gateway.parser import parse_nat_table

    page = await asyncio.wait_for(gateway.get_raw_page("nattable", require_auth=True), timeout=10)
    soup = authenticated_gateway_page(page)
    if not re.search(r"\bNAT\s+Table\b", soup.get_text(" ", strip=True), re.I):
        raise ValueError("The gateway did not return a recognizable NAT table page.")
    # Preserve visible diagnostic rows even when this firmware reports aggregate
    # NAT usage instead of individual connection tuples.
    diagnostic_rows = []
    entries = []
    capacity = None
    for table_index, table_element in enumerate(soup.find_all("table"), 1):
        rows = []
        for row in table_element.find_all("tr", recursive=True):
            if row.find_parent("table") is not table_element:
                continue
            cells = [cell.get_text(" ", strip=True) for cell in row.find_all(["th", "td"], recursive=False)]
            if cells and any(cells):
                rows.append(cells)
                diagnostic_rows.append({"table": table_index, "row": " | ".join(cells)[:1500]})
                if len(cells) == 2 and cells[0].casefold() == "total sessions available":
                    raw_capacity = cells[1].replace(",", "")
                    if raw_capacity.isdecimal():
                        capacity = int(raw_capacity)
        entries.extend(parse_bgw_nat_rows(rows))
    data = json.loads(encode_json(parse_nat_table(page))) if not entries else {"entries": entries}
    if capacity is not None:
        data["max_entries"] = capacity
    with db:
        db.executemany("INSERT INTO router_samples (collected_at,feed,payload) VALUES (?,?,?)", [
            (now(), "nat_diagnostics", encode_json({"rows": diagnostic_rows[:1000]})),
            (now(), "nat", encode_json(data)),
        ])


def internet_block_preview(value, gateway):
    address = ipaddress.ip_address(value.strip())
    if address.is_unspecified or address.is_loopback or address.is_multicast or getattr(address, "scope_id", None):
        raise ValueError("Enter a specific device IPv4 or IPv6 address.")
    try:
        gateway_address = ipaddress.ip_address(gateway)
    except ValueError:
        gateway_address = None
    if address == gateway_address:
        raise ValueError("Enter the home device's IP Address; the selected address belongs to the gateway.")
    return f"{address}/{address.max_prefixlen}"


def valid_hostname(value):
    hostname = value.strip().rstrip(".").encode("idna").decode("ascii").lower()
    labels = hostname.split(".")
    if len(hostname) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
        raise ValueError("Enter a valid DNS hostname.")
    return hostname


def valid_mac(value):
    mac = normalize_mac(value.strip())
    if not re.fullmatch(r"[0-9a-f]{12}", mac):
        raise ValueError("Enter a MAC Address with 12 hexadecimal digits.")
    return mac


def valid_ip(value):
    address = ipaddress.ip_address(value.strip())
    if getattr(address, "scope_id", None):
        raise ValueError("Use an IP Address without an interface zone.")
    return str(address)


def local_cache_action(db, action, fields):
    if os.name != "nt":
        raise ValueError("These cache tools require Windows.")
    if action == "flush_dns":
        powershell_json("$ErrorActionPreference='Stop'; Clear-DnsClientCache; ConvertTo-Json -InputObject 'ok' -Compress")
        message = "Cleared this PC's Windows DNS cache."
    else:
        address = valid_ip(fields.get("neighbor_ip", ""))
        index = int(fields.get("interface_index", "0"))
        if not 1 <= index <= 4294967295:
            raise ValueError("Enter the interface index from the Windows neighbor table.")
        powershell_json(
            "$ErrorActionPreference='Stop'; "
            f"$entry=Get-NetNeighbor -IPAddress '{address}' -InterfaceIndex {index} -ErrorAction Stop; "
            "if ($entry.State -eq 'Permanent') { throw 'This is a static neighbor entry; use Windows network configuration to manage it.' }; "
            "$entry | Remove-NetNeighbor -Confirm:$false; ConvertTo-Json -InputObject 'ok' -Compress"
        )
        message = f"Removed the dynamic Windows neighbor entry for {address} on interface {index}."
    try:
        windows_telemetry(db, False)
    except (OSError, ValueError, subprocess.SubprocessError):
        message += " The next successful poll will refresh the cache tables."
    return message


def management_action(db, action, fields, gateway):
    if action == "enrich_recent":
        enriched, skipped = enrich_recent_captures(db)
        return "packets", f"Added hostname and DNS metadata to {enriched:,} existing packets from recent capture files. {skipped} unavailable files skipped."
    if action in ("flush_dns", "clear_neighbor"):
        return "host-tables", local_cache_action(db, action, fields)

    record_id = int(fields.get("id", "0") or "0")
    if record_id < 0:
        raise ValueError("Invalid record identifier.")
    note = fields.get("note", "").strip()[:300]
    stamp = now()
    with db:
        if action == "save_policy":
            target_type = fields.get("target_type", "")
            target = fields.get("target", "").strip()
            decision = fields.get("decision", "")
            protocol = fields.get("protocol", "Any")
            port = fields.get("port", "").strip()
            if decision not in ("Drop", "Allow") or protocol not in ("Any", "TCP", "UDP", "ICMP", "ICMPv6"):
                raise ValueError("Choose a valid action and protocol.")
            if target_type in ("source_ip", "destination_ip"):
                if "/" in target:
                    target = str(ipaddress.ip_network(target, strict=True))
                elif target_type == "source_ip":
                    target = internet_block_preview(target, gateway)
                else:
                    target = valid_ip(target)
            elif target_type == "mac":
                target = valid_mac(target)
                protocol, port = "Any", ""
            elif target_type == "hostname":
                target = valid_hostname(target)
                protocol, port = "Any", ""
            else:
                raise ValueError("Choose a source IP, destination IP, MAC or hostname policy.")
            if port and (protocol not in ("TCP", "UDP") or not port.isascii() or not port.isdecimal() or int(port) > 65535):
                raise ValueError("Enter a TCP or UDP port between 0 and 65535, or leave it blank.")
            values = (stamp, target_type, target, decision, protocol, port, note)
            if record_id:
                result = db.execute("UPDATE siem_policy_drafts SET updated_at=?,target_type=?,target=?,action=?,protocol=?,port=?,note=? WHERE id=?", (*values, record_id))
                if result.rowcount != 1:
                    raise ValueError("Policy draft not found.")
            else:
                db.execute("INSERT INTO siem_policy_drafts (created_at,updated_at,target_type,target,action,protocol,port,note) VALUES (?,?,?,?,?,?,?,?)", (stamp, *values))
            return "acl", "Policy draft saved. Review and apply it in the gateway when ready."
        if action == "delete_policy":
            db.execute("DELETE FROM siem_policy_drafts WHERE id=?", (record_id,))
            return "acl", "Policy draft removed."
        if action == "save_reference":
            kind = fields.get("kind", "")
            key, value = fields.get("key", "").strip(), fields.get("value", "").strip()
            if kind == "dns":
                key, value = valid_hostname(key), valid_ip(value)
            elif kind == "arp":
                key, value = str(ipaddress.IPv4Address(key)), valid_mac(value)
            elif kind == "mac":
                key = valid_mac(key)
                if not value or len(value) > 120:
                    raise ValueError("Enter a device label up to 120 characters.")
            else:
                raise ValueError("Choose a DNS, ARP or MAC reference entry.")
            if record_id:
                result = db.execute("UPDATE siem_reference_entries SET updated_at=?,kind=?,key=?,value=?,note=? WHERE id=?", (stamp, kind, key, value, note, record_id))
                if result.rowcount != 1:
                    raise ValueError("Reference entry not found.")
            else:
                db.execute("""INSERT INTO siem_reference_entries (created_at,updated_at,kind,key,value,note) VALUES (?,?,?,?,?,?)
                    ON CONFLICT(kind,key) DO UPDATE SET updated_at=excluded.updated_at,value=excluded.value,note=excluded.note""", (stamp, stamp, kind, key, value, note))
            return "host-tables", "SIEM reference entry saved."
        if action == "delete_reference":
            db.execute("DELETE FROM siem_reference_entries WHERE id=?", (record_id,))
            return "host-tables", "SIEM reference entry removed."
        if action == "save_watch":
            kind = fields.get("kind", "")
            value = fields.get("value", "")
            if kind == "ip":
                value = valid_ip(value)
            elif kind == "mac":
                value = valid_mac(value)
            elif kind == "hostname":
                value = valid_hostname(value)
            else:
                raise ValueError("Choose an IP, MAC or hostname to watch.")
            if record_id:
                result = db.execute("UPDATE siem_watchlist SET kind=?,value=?,note=? WHERE id=?", (kind, value, note, record_id))
                if result.rowcount != 1:
                    raise ValueError("Watchlist entry not found.")
            else:
                db.execute("""INSERT INTO siem_watchlist (created_at,kind,value,note) VALUES (?,?,?,?)
                    ON CONFLICT(kind,value) DO UPDATE SET note=excluded.note""", (stamp, kind, value, note))
            return "alerts", "Watchlist entry saved. Matching captured packets will appear below."
        if action == "delete_watch":
            db.execute("DELETE FROM siem_watchlist WHERE id=?", (record_id,))
            return "alerts", "Watchlist entry removed."
    raise ValueError("Unknown management action.")


def tshark():
    path = shutil.which("tshark")
    if not path and os.name == "nt":
        candidate = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Wireshark" / "tshark.exe"
        if candidate.is_file():
            path = str(candidate)
    if not path:
        raise SystemExit("TShark was not found. Enable TShark in the Wireshark installer.")
    return path


def capture_digest(file):
    with file.open("rb") as stream:
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def tshark_rows(file, fields):
    cmd = [tshark(), "-n", "-r", str(file), "-T", "fields",
           "-E", "header=n", "-E", "separator=/t", "-E", "quote=d", "-E", "occurrence=f"]
    for field in fields.values():
        cmd += ["-e", field]
    result = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", check=True)
    reader = csv.reader(io.StringIO(result.stdout), delimiter="\t")
    for values in reader:
        if len(values) != len(fields):
            raise ValueError("Unexpected number of columns from TShark.")
        # TShark can rename display-column headers between versions.
        yield dict(zip(fields, values))


def import_capture(db, file):
    capture_id = capture_digest(file)
    before = db.total_changes
    with db:
        for item in tshark_rows(file, FIELDS):
            db.execute("""
                INSERT INTO siem_packets VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(capture_id, frame) DO NOTHING
            """, (
                capture_id, int(item["frame"]), float(item["time_epoch"]),
                item["src_ipv4"] or item["src_ipv6"] or item["arp_sender_ip"],
                item["dst_ipv4"] or item["dst_ipv6"] or item["arp_target_ip"],
                item["src_mac"], item["dst_mac"], item["tcp_src_port"] or item["udp_src_port"],
                item["tcp_dst_port"] or item["udp_dst_port"], item["protocol"], int(item["length"]),
                item["dns_name"], item["dns_is_response"],
                int(item["tcp_syn"].lower() in ("1", "true") and item["tcp_ack"].lower() in ("0", "false")),
                str(file), encode_json(item),
            ))
    print(f"{file.name}: imported {db.total_changes - before} packets", flush=True)


def enrich_recent_captures(db, limit=12):
    names = ("dns_type", "dns_a", "dns_aaaa", "dns_cname", "tls_server_name", "http_host", "interface_name")
    fields = {name: FIELDS[name] for name in ("frame", *names)}
    sessions = db.execute("""
        SELECT capture_id,capture_file FROM siem_packets
        WHERE time_epoch >= (SELECT max(time_epoch)-3600 FROM siem_packets)
          AND json_type(details,'$.tls_server_name') IS NULL
        GROUP BY capture_id ORDER BY max(time_epoch) DESC LIMIT ?
    """, (limit,)).fetchall()
    enriched, skipped = 0, 0
    folder = (ROOT / "captures").resolve()
    # Add missing fields only. Existing packet rows, IDs and stored field values stay intact.
    inserts = ", ".join(f"'$.{name}', ?" for name in names)
    for capture_id, path in sessions:
        file = Path(path).resolve()
        try:
            if not file.is_relative_to(folder) or not file.is_file() or capture_digest(file) != capture_id:
                skipped += 1
                continue
            rows = list(tshark_rows(file, fields))
            before = db.total_changes
            with db:
                db.executemany(f"""
                    UPDATE siem_packets SET details=json_insert(details,{inserts})
                    WHERE capture_id=? AND frame=? AND json_type(details,'$.tls_server_name') IS NULL
                """, ((*[item[name] for name in names], capture_id, int(item["frame"])) for item in rows))
            enriched += db.total_changes - before
        except (OSError, ValueError, subprocess.CalledProcessError):
            skipped += 1
    return enriched, skipped


def update_capture_session(db, session_id, *, interface=None, interval=None, finished=False):
    with db:
        if interface is not None:
            db.execute("INSERT INTO siem_capture_sessions VALUES (?,?,?,?,NULL,NULL)",
                       (session_id, interface, interval, now()))
        elif finished:
            db.execute("UPDATE siem_capture_sessions SET ended_at=? WHERE session_id=?", (now(), session_id))
        else:
            db.execute("UPDATE siem_capture_sessions SET last_batch_at=? WHERE session_id=?", (now(), session_id))


def capture(args):
    folder = ROOT / "captures"
    folder.mkdir(exist_ok=True)
    dumpcap_name = "dumpcap.exe" if os.name == "nt" else "dumpcap"
    dumpcap_path = Path(tshark()).with_name(dumpcap_name)
    if not dumpcap_path.is_file():
        found = shutil.which(dumpcap_name)
        if not found:
            raise SystemExit("Dumpcap was not found. Install the Wireshark capture tools.")
        dumpcap_path = Path(found)

    prefix = f"capture-{uuid.uuid4().hex}"
    command = [str(dumpcap_path), "-q", "-i", args.interface,
               "-b", f"duration:{args.interval}", "-b", "filesize:20000",
               "-b", "printname:stdout", "-w", str(folder / f"{prefix}.pcapng")]
    if args.batches is not None:
        command += ["-a", f"files:{args.batches}"]

    print(f"Capturing on interface {args.interface}; importing every {args.interval}s. Ctrl+C to stop.", flush=True)
    imported = set()
    with closing(database()) as db, subprocess.Popen(
        command, stdout=subprocess.PIPE, text=True, encoding="utf-8", errors="replace"
    ) as process:
        try:
            update_capture_session(db, prefix, interface=args.interface, interval=args.interval)
            for line in process.stdout:
                # Dumpcap announces each file when it closes it. The next file
                # is captured concurrently while the importer reads this one.
                path = Path(line.strip()).resolve()
                if path.is_file():
                    import_capture(db, path)
                    imported.add(path)
                    update_capture_session(db, prefix)
            code = process.wait()
            if code:
                raise subprocess.CalledProcessError(code, command)
        except KeyboardInterrupt:
            # On a shared Windows console, Dumpcap also receives Ctrl+C.
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.terminate()
                process.wait()
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait()
            # Include the final file even if Ctrl+C interrupted stdout or import.
            for path in sorted(folder.glob(f"{prefix}*.pcapng")):
                if path.resolve() in imported:
                    continue
                try:
                    import_capture(db, path.resolve())
                    update_capture_session(db, prefix)
                except (OSError, ValueError, sqlite3.Error, subprocess.CalledProcessError) as error:
                    print(f"Could not import {path.name}: {error}. Capture retained; use the import command to retry.", flush=True)
            update_capture_session(db, prefix, finished=True)


def table(db, title, sql, source, empty, params=()):
    cursor = db.execute(sql, params)
    names = [col[0] for col in cursor.description]
    visible = [name for name in names if name not in ("packet_key", "capture_file")]
    columns = "".join(f"<th scope='col'>{html.escape(name.replace('_', ' '))}</th>" for name in visible)
    device_actions = title in ("AT&T device inventory", "Gateway MAC table")
    if device_actions:
        columns += "<th scope='col'>Actions</th>"
    rows = []
    for row in cursor:
        record = dict(zip(names, row))
        row_key = record.get("packet_key") or hashlib.sha256(repr(row).encode()).hexdigest()
        cells = []
        for name in visible:
            value = "" if record[name] is None else str(record[name])
            escaped = html.escape(value)
            if name in ("ip", "src_ip", "dst_ip", "source_ip", "destination_ip", "client", "resolver", "destination", "source") and value:
                try:
                    ipaddress.ip_address(value)
                    href = html.escape("/packets?" + urlencode({"ip": value, "window": params.get("window", "15m") if isinstance(params, dict) else "15m"}), quote=True)
                    escaped = f'<a class="cell-link" href="{href}">{escaped}</a>'
                except ValueError:
                    pass
            elif name in ("domain", "hostname") and value:
                href = html.escape("/packets?" + urlencode({"hostname": value, "window": params.get("window", "15m") if isinstance(params, dict) else "15m"}), quote=True)
                escaped = f'<a class="cell-link" href="{href}">{escaped.replace(".", ".<wbr>")}</a>'
            elif name == "protocol" and value:
                escaped = f'<span class="protocol">{escaped}</span>'
            elif name in ("mac", "observed_mac", "expected_mac") and value:
                escaped = html.escape(siem_dashboard.display_mac(value))
            elif name == "status" and value:
                css = "online" if value.lower() in ("on", "online", "active") else "muted"
                escaped = f'<span class="state {css}">{escaped}</span>'
            elif name == "summary" and len(value) > 140:
                escaped = f'<span title="{html.escape(value, quote=True)}">{html.escape(value[:140])}…</span>'
            elif name == "details" or len(value) > 180:
                try:
                    formatted = json.dumps(json.loads(value), indent=2, ensure_ascii=False)
                except ValueError:
                    formatted = value
                key = html.escape(f"{title}:{row_key}:{name}", quote=True)
                if name == "details":
                    summary = "View packet"
                    formatted += "\n\nCapture file: " + str(record.get("capture_file", ""))
                else:
                    summary = value[:90] + "…"
                escaped = (f'<details data-key="{key}"><summary>{html.escape(summary)}</summary>'
                           f'<pre>{html.escape(formatted)}</pre></details>')
            escaped += siem_dashboard.organization_placeholder(value)
            cells.append(f'<td class="col-{name}">{escaped or "—"}</td>')
        if device_actions:
            ip = record.get("ip") or ""
            try:
                ipaddress.ip_address(ip)
                href = html.escape("/acl?" + urlencode({"source_ip": ip}), quote=True)
                flows = html.escape("/connections?" + urlencode({"ip": ip}), quote=True)
                cells.append(f'<td><a class="cell-link" href="{flows}">Gateway flows</a> · <a class="cell-link" href="{href}">Ban draft</a></td>')
            except ValueError:
                cells.append("<td>—</td>")
        rows.append("<tr>" + "".join(cells) + "</tr>")
    body = "".join(rows) or f'<tr><td class="empty" colspan="{len(visible) + int(device_actions)}">{html.escape(empty)}</td></tr>'
    return (f'<section data-panel="{html.escape(title, quote=True)}"><h2>{title}</h2>'
            f'<p class="source">{html.escape(source)}</p><div class="scroll">'
            f'<table><thead><tr>{columns}</tr></thead><tbody>{body}</tbody></table></div></section>')


PANELS = {
    "overview": (
        ("Gateway feeds", """
            SELECT feed, max(collected_at) AS last_poll_utc, count(*) AS samples
            FROM router_samples WHERE feed NOT IN ('local_neighbors','local_dns_cache') GROUP BY feed ORDER BY feed
        """),
        ("New device alerts", """
            SELECT observed_at AS received_utc, category, payload
            FROM siem_events WHERE category = 'new_device' ORDER BY observed_at DESC LIMIT 100
        """),
        ("Windows login records", """
            SELECT json_extract(payload,'$.time') AS event_utc, category,
                   json_extract(payload,'$.account') AS account,
                   json_extract(payload,'$.ip') AS ip,
                   json_extract(payload,'$.logon_type') AS logon_type, payload
            FROM siem_events WHERE category IN ('login_success','login_failure')
            ORDER BY observed_at DESC LIMIT 100
        """),
        ("Traffic counters", """
            SELECT collected_at AS time_utc,
                   json_extract(payload,'$.ipv4_stats.rx_packets') AS received_packets,
                   json_extract(payload,'$.ipv4_stats.tx_packets') AS sent_packets,
                   json_extract(payload,'$.ipv4_stats.rx_bytes') AS received_bytes,
                   json_extract(payload,'$.ipv4_stats.tx_bytes') AS sent_bytes
            FROM router_samples WHERE feed='broadband' ORDER BY id DESC LIMIT 30
        """),
    ),
    "devices": (
        ("AT&T device inventory", """
            SELECT json_extract(d.value,'$.name') AS name,
                   json_extract(d.value,'$.ip_address') AS ip,
                   json_extract(d.value,'$.mac_address') AS mac,
                   (SELECT value FROM siem_reference_entries WHERE kind='mac' AND key=lower(replace(replace(json_extract(d.value,'$.mac_address'),':',''),'-',''))) AS siem_label,
                   json_extract(d.value,'$.status') AS status,
                   json_extract(d.value,'$.connection_type') AS connection
            FROM json_each((SELECT payload FROM router_samples WHERE feed='devices'
                            ORDER BY id DESC LIMIT 1), '$.devices') AS d
        """),
        ("Gateway LAN and NAT snapshots", """
            SELECT feed, collected_at AS time_utc, payload FROM router_samples
            WHERE id IN (SELECT max(id) FROM router_samples
                         WHERE feed IN ('lan','nat') GROUP BY feed) ORDER BY feed
        """),
    ),
    "firewall": (
        ("AT&T firewall log", """
            SELECT json_extract(f.value,'$.timestamp') AS router_time,
                   json_extract(f.value,'$.source_ip') AS source,
                   json_extract(f.value,'$.destination_ip') AS destination,
                   json_extract(f.value,'$.protocol') AS protocol,
                   json_extract(f.value,'$.reason') AS reason
            FROM json_each((SELECT payload FROM router_samples WHERE feed='firewall'
                            ORDER BY id DESC LIMIT 1), '$.entries') AS f
            ORDER BY router_time DESC
        """),
    ),
    "connections": (
        ("Filtered gateway connections", NAT_CONNECTIONS + """
            WHERE (:ip = '' OR source_ip = :ip OR destination_ip = :ip)
              AND (:protocol = '' OR lower(protocol) = lower(:protocol))
              AND (:port = '' OR CAST(source_port AS INTEGER) = CAST(:port AS INTEGER) OR CAST(destination_port AS INTEGER) = CAST(:port AS INTEGER))
            ORDER BY source_ip, destination_ip, destination_port
        """),
        ("Gateway connection sample history", """
            SELECT collected_at AS sampled_utc, json_array_length(payload,'$.entries') AS reported_connections,
                   json_extract(payload,'$.max_entries') AS table_capacity
            FROM router_samples WHERE feed='nat' ORDER BY id DESC LIMIT 100
        """),
        ("Gateway NAT diagnostics", """
            SELECT collected_at AS sampled_utc, json_extract(r.value,'$.table') AS page_table,
                   json_extract(r.value,'$.row') AS reported_fields
            FROM (SELECT collected_at,payload FROM router_samples WHERE feed='nat_diagnostics' ORDER BY id DESC LIMIT 1) AS s,
                 json_each(s.payload,'$.rows') AS r
        """),
    ),
    "network": (
        ("Gateway NAT connections", NAT_CONNECTIONS + "ORDER BY source_ip, destination_ip, destination_port"),
        ("Gateway MAC table", """
            SELECT json_extract(d.value,'$.mac_address') AS mac,
                   json_extract(d.value,'$.ip_address') AS ip,
                   json_extract(d.value,'$.name') AS device,
                   json_extract(d.value,'$.status') AS status,
                   json_extract(d.value,'$.connection_type') AS connection
            FROM json_each((SELECT payload FROM router_samples WHERE feed='devices' ORDER BY id DESC LIMIT 1), '$.devices') AS d
            ORDER BY status DESC, device
        """),
    ),
    "host-tables": (
        ("Windows ARP table", """
            SELECT json_extract(d.value,'$.IPAddress') AS ip,
                   json_extract(d.value,'$.LinkLayerAddress') AS mac,
                   json_extract(d.value,'$.InterfaceIndex') AS interface_index,
                   json_extract(d.value,'$.State') AS state,
                   (SELECT value FROM siem_reference_entries WHERE kind='arp' AND key=json_extract(d.value,'$.IPAddress')) AS expected_mac
            FROM json_each((SELECT payload FROM router_samples WHERE feed='local_neighbors' ORDER BY id DESC LIMIT 1)) AS d
            WHERE instr(ip,':') = 0 ORDER BY interface_index, ip
        """),
        ("Windows IPv6 neighbor table", """
            SELECT json_extract(d.value,'$.IPAddress') AS ip,
                   json_extract(d.value,'$.LinkLayerAddress') AS mac,
                   json_extract(d.value,'$.InterfaceIndex') AS interface_index,
                   json_extract(d.value,'$.State') AS state
            FROM json_each((SELECT payload FROM router_samples WHERE feed='local_neighbors' ORDER BY id DESC LIMIT 1)) AS d
            WHERE instr(ip,':') > 0 ORDER BY interface_index, ip
        """),
        ("Captured DNS names", f"""
            SELECT dns_name AS domain, protocol, count(*) AS queries,
                   datetime(max(time_epoch),'unixepoch','localtime') AS last_seen
            FROM siem_packets WHERE {DNS_QUERY}
            GROUP BY dns_name, protocol ORDER BY max(time_epoch) DESC LIMIT 250
        """),
        ("Windows DNS cache", """
            SELECT json_extract(d.value,'$.Entry') AS domain,
                   json_extract(d.value,'$.Name') AS name,
                   json_extract(d.value,'$.Type') AS record_type,
                   json_extract(d.value,'$.Data') AS value,
                   json_extract(d.value,'$.TimeToLive') AS ttl_seconds,
                   (SELECT value FROM siem_reference_entries WHERE kind='dns' AND key=lower(json_extract(d.value,'$.Entry'))) AS expected_ip
            FROM json_each((SELECT payload FROM router_samples WHERE feed='local_dns_cache' ORDER BY id DESC LIMIT 1)) AS d
            ORDER BY domain, record_type
        """),
        ("Observed ARP sender mappings", """
            SELECT json_extract(details,'$.arp_sender_ip') AS ip,
                   json_extract(details,'$.arp_sender_mac') AS mac,
                   count(*) AS observed_packets,
                   datetime(max(time_epoch),'unixepoch','localtime') AS last_seen
            FROM siem_packets WHERE time_epoch >= (strftime('%s','now')-86400)
              AND protocol='ARP' AND json_extract(details,'$.arp_sender_ip') != ''
            GROUP BY ip,mac ORDER BY max(time_epoch) DESC LIMIT 250
        """),
    ),
    "acl": (
        ("Gateway firewall configuration", """
            SELECT collected_at AS sampled_utc,
                   CASE json_extract(payload,'$.packet_filter_enabled') WHEN 1 THEN 'Enabled' WHEN 0 THEN 'Disabled' END AS packet_filter,
                   CASE json_extract(payload,'$.ip_passthrough_enabled') WHEN 1 THEN 'Enabled' WHEN 0 THEN 'Disabled' END AS ip_passthrough,
                   CASE json_extract(payload,'$.firewall_advanced_enabled') WHEN 1 THEN 'Enabled' WHEN 0 THEN 'Disabled' END AS advanced_firewall
            FROM router_samples WHERE feed='firewall_status' ORDER BY id DESC LIMIT 1
        """),
        ("Gateway MAC access control", """
            SELECT collected_at AS sampled_utc,
                   json_extract(payload,'$.home_2_4ghz_mode') AS home_2_4_ghz,
                   json_extract(payload,'$.home_5ghz_mode') AS home_5_ghz,
                   json_extract(payload,'$.guest_2_4ghz_mode') AS guest_2_4_ghz,
                   json_array_length(payload,'$.entries') AS entries,
                   json_extract(payload,'$.entries') AS payload
            FROM router_samples WHERE feed='mac_filter' ORDER BY id DESC LIMIT 1
        """),
        ("Gateway advanced firewall", """
            SELECT collected_at AS sampled_utc, payload
            FROM router_samples WHERE feed='firewall_advanced' ORDER BY id DESC LIMIT 1
        """),
    ),
    "packets": (
        ("Packet stream", f"""
            SELECT datetime(time_epoch,'unixepoch','localtime') AS local_time,
                   {PACKET_SOURCE_IP} AS source_ip, src_port AS source_port,
                   {PACKET_DESTINATION_IP} AS destination_ip, dst_port AS destination_port,
                   protocol, bytes, {HOSTNAME} AS hostname,
                   json_extract(details,'$.summary') AS summary,
                   details, capture_file, capture_id || ':' || frame AS packet_key
            FROM siem_packets WHERE {PACKET_FILTER}
            ORDER BY time_epoch DESC LIMIT 250
        """),
        ("Internet DNS requests", f"""
            SELECT datetime(time_epoch,'unixepoch','localtime') AS local_time, src_ip AS client,
                   src_mac AS mac, dst_ip AS destination, protocol, dns_name AS domain
            FROM siem_packets WHERE {DNS_QUERY} AND protocol='DNS' COLLATE NOCASE AND {PACKET_FILTER}
            ORDER BY time_epoch DESC LIMIT 150
        """),
        ("Multicast DNS requests", f"""
            SELECT datetime(time_epoch,'unixepoch','localtime') AS local_time, src_ip AS client,
                   src_mac AS mac, dst_ip AS destination, protocol, dns_name AS domain
            FROM siem_packets WHERE {DNS_QUERY} AND protocol='MDNS' COLLATE NOCASE AND {PACKET_FILTER}
            ORDER BY time_epoch DESC LIMIT 150
        """),
        ("Visible TLS and HTTP hostnames", f"""
            SELECT datetime(time_epoch,'unixepoch','localtime') AS local_time,
                   src_ip AS source_ip, dst_ip AS destination_ip, dst_port AS destination_port, protocol,
                   COALESCE(NULLIF(json_extract(details,'$.tls_server_name'),''),json_extract(details,'$.http_host')) AS hostname,
                   CASE WHEN json_extract(details,'$.tls_server_name') != '' THEN 'TLS SNI' ELSE 'HTTP Host' END AS evidence,
                   details, capture_file, capture_id || ':' || frame AS packet_key
            FROM siem_packets WHERE {PACKET_FILTER}
              AND (json_extract(details,'$.tls_server_name') != '' OR json_extract(details,'$.http_host') != '')
            ORDER BY time_epoch DESC LIMIT 150
        """),
        ("DNS answers", f"""
            SELECT datetime(time_epoch,'unixepoch','localtime') AS local_time,
                   src_ip AS resolver, dst_ip AS client, dns_name AS domain,
                   json_extract(details,'$.dns_a') AS ipv4_answer,
                   json_extract(details,'$.dns_aaaa') AS ipv6_answer,
                   json_extract(details,'$.dns_cname') AS canonical_name,
                   details, capture_file, capture_id || ':' || frame AS packet_key
            FROM siem_packets WHERE {PACKET_FILTER} AND dns_name != '' AND lower(dns_is_response) IN ('1','true')
            ORDER BY time_epoch DESC LIMIT 150
        """),
    ),
    "alerts": (
        ("Watchlist packet matches", f"""
            SELECT datetime(p.time_epoch,'unixepoch','localtime') AS local_time,
                   w.kind AS match_type, w.value AS watched_value, p.src_ip AS source_ip,
                   p.dst_ip AS destination_ip, p.protocol, {HOSTNAME} AS hostname,
                   p.bytes, p.details, p.capture_file, p.capture_id || ':' || p.frame || ':' || w.id AS packet_key
            FROM siem_packets AS p JOIN siem_watchlist AS w ON (
                (w.kind='ip' AND (w.value=p.src_ip OR w.value=p.dst_ip)) OR
                (w.kind='mac' AND (w.value=lower(replace(replace(p.src_mac,':',''),'-','')) OR w.value=lower(replace(replace(p.dst_mac,':',''),'-','')))) OR
                (w.kind='hostname' AND (lower({HOSTNAME})=w.value OR lower({HOSTNAME}) LIKE '%.' || w.value))
            ) WHERE p.time_epoch >= :since ORDER BY p.time_epoch DESC LIMIT 250
        """),
        ("Security events", """
            SELECT observed_at AS received_utc, category, payload
            FROM siem_events WHERE category != 'firewall' ORDER BY observed_at DESC LIMIT 100
        """),
        ("Observed ARP reference differences", """
            SELECT r.key AS ip, r.value AS expected_mac,
                   json_extract(p.details,'$.arp_sender_mac') AS observed_mac,
                   count(*) AS observations, datetime(max(p.time_epoch),'unixepoch','localtime') AS last_seen
            FROM siem_packets AS p JOIN siem_reference_entries AS r
              ON r.kind='arp' AND r.key=json_extract(p.details,'$.arp_sender_ip')
            WHERE p.time_epoch >= :since AND p.protocol='ARP'
              AND json_extract(p.details,'$.arp_sender_mac') != ''
              AND r.value != lower(replace(replace(json_extract(p.details,'$.arp_sender_mac'),':',''),'-',''))
            GROUP BY r.key,r.value,observed_mac ORDER BY max(p.time_epoch) DESC LIMIT 100
        """),
        ("Gateway firewall event history", """
            SELECT observed_at AS collected_utc, json_extract(payload,'$.timestamp') AS router_time,
                   json_extract(payload,'$.source_ip') AS source_ip,
                   json_extract(payload,'$.destination_ip') AS destination_ip,
                   json_extract(payload,'$.protocol') AS protocol, json_extract(payload,'$.reason') AS reason
            FROM siem_events WHERE category='firewall' ORDER BY observed_at DESC LIMIT 200
        """),
    ),
}

POLL_COMMAND = "python home_siem.py"
CAPTURE_COMMAND = "python home_siem.py"
PANEL_INFO = {
    "Gateway feeds": ("AT&T gateway polling · latest successful samples", f"No gateway samples. Run {POLL_COMMAND}."),
    "New device alerts": ("AT&T gateway device inventory · changes detected after the initial poll", f"No new-device alerts. Run {POLL_COMMAND} to establish and update the device baseline."),
    "Windows login records": ("Windows Security log · this PC only · events 4624 and 4625", "No local login records. Run python home_siem.py run --windows-logins in an administrator PowerShell; the Security log may have no recent events."),
    "Traffic counters": ("AT&T gateway broadband polling · cumulative gateway IPv4 totals", f"No broadband samples. Run {POLL_COMMAND} and check the broadband feed."),
    "AT&T device inventory": ("AT&T gateway polling · latest device records", f"No device records in the latest sample. Run {POLL_COMMAND} and check the devices feed."),
    "Gateway LAN and NAT snapshots": ("AT&T gateway polling · LAN status and optional NAT table", "No LAN or NAT samples. Connect gateway management under Gateway flows to request protected NAT data."),
    "AT&T firewall log": ("AT&T gateway polling · latest router firewall entries", f"No firewall entries in the latest sample. Run {POLL_COMMAND} and check the firewall feed; the router may have no entries."),
    "Gateway NAT connections": ("AT&T gateway · latest reported active NAT connection entries, when provided by the gateway", "No NAT entries returned. Connect gateway management under Gateway flows using your Device Access Code."),
    "Filtered gateway connections": ("AT&T BGW320 · current sampled NAT connections for devices across the gateway; addresses and ports only", "No matching gateway connections. Connect gateway management above to request protected NAT data."),
    "Gateway connection sample history": ("AT&T BGW320 · number of entries returned in each NAT snapshot", "No authenticated NAT samples available yet."),
    "Gateway NAT diagnostics": ("AT&T BGW320 · visible fields returned by its authenticated NAT diagnostics page, including any aggregate usage it exposes", "No authenticated NAT diagnostics page has been received."),
    "Gateway MAC table": ("AT&T device inventory · remembered and current devices with reported MAC and IP Addresses", "No gateway device records. Start python home_siem.py."),
    "Windows ARP table": ("Windows IPv4 neighbor cache · this PC's ARP entries", "No IPv4 neighbors in the latest local sample. Start python home_siem.py."),
    "Windows IPv6 neighbor table": ("Windows IPv6 Neighbor Discovery cache · this PC only", "No IPv6 neighbor entries. Start python home_siem.py."),
    "Captured DNS names": ("TShark · names visible in DNS or mDNS query packets on the selected capture interface", "No query names captured. Start python home_siem.py."),
    "Windows DNS cache": ("Windows DNS Client cache · this PC only; cached entries may expire or be unavailable", "No current Windows DNS cache entries. The browser may use its own resolver or cache."),
    "Observed ARP sender mappings": ("TShark · ARP senders visible on the capture interface over the last 24 hours", "No ARP sender mappings observed in this period."),
    "Gateway firewall configuration": ("AT&T gateway · latest reported firewall status", "No firewall status sample. Start python home_siem.py."),
    "Gateway MAC access control": ("AT&T gateway · latest Wi-Fi MAC filter configuration", "No authenticated MAC filter sample. Connect gateway management above."),
    "Gateway advanced firewall": ("AT&T gateway · latest reported advanced firewall and IPv6 reflexive ACL settings", "No authenticated advanced firewall sample. Connect gateway management above."),
    "Internet DNS requests": ("Standard DNS queries visible to this capture interface. Gateway flows provide IP and port metadata without DNS names.", "No standard DNS requests in these filters. Clear the filters or expand the time range."),
    "Multicast DNS requests": ("Local device discovery queries visible to this capture interface.", "No multicast DNS requests in these filters."),
    "Packet stream": ("TShark · individual packets visible on the selected capture interface · newest 250 matching packets", "No matching packets. Try a larger time window or start capture with python home_siem.py."),
    "Visible TLS and HTTP hostnames": ("TShark · readable TLS SNI (including some QUIC handshakes) and HTTP Host fields; encrypted or reused connections may hide names", "No visible TLS or HTTP hostnames for this time range. New captures contain these fields."),
    "DNS answers": ("TShark · visible DNS response records; first recorded A, AAAA or CNAME for each decoded field", "No visible DNS responses for these filters."),
    "Watchlist packet matches": ("SIEM watchlist · observed packet headers and visible hostnames matching your watch entries in the last hour", "No matching packet activity. Add an IP, MAC or hostname to the watchlist."),
    "Security events": ("SIEM event records · new device alerts and optional local Windows logins", "No recent security events."),
    "Observed ARP reference differences": ("SIEM investigation references · captured sender MAC differs from a user-saved expected mapping in the last hour", "No matching ARP differences observed in this time range."),
    "Gateway firewall event history": ("AT&T gateway · deduplicated observed firewall log entries", "No firewall events recorded."),
}


def options_html(options, selected):
    return "".join(f'<option value="{html.escape(value, quote=True)}"{" selected" if value == selected else ""}>{html.escape(label)}</option>'
                   for value, label in options)


def form_hidden(token, action, record_id=0):
    return (f'<input type="hidden" name="token" value="{html.escape(token, quote=True)}">'
            f'<input type="hidden" name="action" value="{action}">'
            f'<input type="hidden" name="id" value="{record_id}">')


def editing_row(db, query, parameter, sql):
    value = query.get(parameter, [""])[0]
    if value.isascii() and value.isdecimal():
        return db.execute(sql, (int(value),)).fetchone()
    return None


def managed_list(title, description, headings, rows, page, edit_parameter, delete_action, token):
    columns = "".join(f"<th>{html.escape(heading)}</th>" for heading in headings) + "<th>Actions</th>"
    body = []
    for row in rows:
        record_id, *values = row
        cells = "".join(f'<td class="wrap-cell">{html.escape(str(value or "—"))}</td>' for value in values)
        edit = f"/{page}?{edit_parameter}={record_id}"
        actions = (f'<td><div class="row-actions"><a class="cell-link" href="{edit}">Edit</a>'
                   f'<form method="post" action="/manage">{form_hidden(token, delete_action, record_id)}'
                   '<button class="subtle" type="submit">Remove</button></form></div></td>')
        body.append(f"<tr>{cells}{actions}</tr>")
    if not body:
        body = [f'<tr><td class="empty" colspan="{len(headings)+1}">No entries saved.</td></tr>']
    return (f'<section><h2>{html.escape(title)}</h2><p class="source">{html.escape(description)}</p>'
            f'<div class="scroll"><table><thead><tr>{columns}</tr></thead><tbody>{"".join(body)}</tbody></table></div></section>')


def policy_workspace(db, query, token, source_ip):
    edit = editing_row(db, query, "edit_policy", "SELECT id,target_type,target,action,protocol,port,note FROM siem_policy_drafts WHERE id=?")
    record_id, kind, target, decision, protocol, port, note = edit or (0, "source_ip", source_ip, "Drop", "Any", "", "")
    kinds = [("source_ip", "Home device source IP / CIDR"), ("destination_ip", "Remote destination IP / CIDR"),
             ("mac", "Device MAC"), ("hostname", "DNS hostname")]
    protocols = [(p, p) for p in ("Any", "TCP", "UDP", "ICMP", "ICMPv6")]
    form = f"""<section><h2>{'Edit gateway rule draft' if record_id else 'Prepare a gateway ACL rule'}</h2>
        <p class="source">Saved SIEM policy drafts · application through the authenticated BGW320 is still pending.</p>
        <form class="actions editor" method="post" action="/manage">{form_hidden(token,'save_policy',record_id)}
        <label>Target type<select name="target_type">{options_html(kinds,kind)}</select></label>
        <label>Address / hostname<input name="target" value="{html.escape(target,quote=True)}" required></label>
        <label>Action<select name="decision">{options_html([('Drop','Drop'),('Allow','Allow')],decision)}</select></label>
        <label>Protocol<select name="protocol">{options_html(protocols,protocol)}</select></label>
        <label>Port<input name="port" type="number" min="0" max="65535" value="{html.escape(port,quote=True)}" placeholder="Any"></label>
        <label>Note<input name="note" maxlength="300" value="{html.escape(note,quote=True)}" placeholder="Reason for rule"></label>
        <button type="submit">Save draft</button><a class="refresh" href="/acl">New draft</a></form></section>"""
    rows = db.execute("SELECT id,target_type,target,action,protocol,port,note,'Draft' FROM siem_policy_drafts ORDER BY updated_at DESC").fetchall()
    return form + managed_list("Saved policy drafts", "Locally stored rules awaiting review and application by the gateway.",
                               ("Target type", "Target", "Action", "Protocol", "Port", "Note", "State"), rows, "acl", "edit_policy", "delete_policy", token)


def reference_workspace(db, query, token):
    edit = editing_row(db, query, "edit_reference", "SELECT id,kind,key,value,note FROM siem_reference_entries WHERE id=?")
    record_id, kind, key, value, note = edit or (0, "dns", "", "", "")
    form = f"""<section><h2>{'Edit reference entry' if record_id else 'Manage SIEM reference entries'}</h2>
        <p class="source">Keep editable expected DNS/IP mappings, ARP/IP-to-MAC mappings and MAC device labels in the SIEM database.</p>
        <form class="actions editor" method="post" action="/manage">{form_hidden(token,'save_reference',record_id)}
        <label>Table<select name="kind">{options_html([('dns','DNS: hostname → IP'),('arp','ARP: IPv4 → MAC'),('mac','MAC: device label')],kind)}</select></label>
        <label>Key<input name="key" value="{html.escape(key,quote=True)}" required placeholder="Hostname, IP, or MAC"></label>
        <label>Expected value / label<input name="value" value="{html.escape(value,quote=True)}" required></label>
        <label>Note<input name="note" maxlength="300" value="{html.escape(note,quote=True)}"></label>
        <button type="submit">Save entry</button><a class="refresh" href="/host-tables">New entry</a></form></section>"""
    rows = db.execute("SELECT id,kind,key,value,note FROM siem_reference_entries ORDER BY kind,key").fetchall()
    cache_tools = f"""<section><h2>Windows local cache tools</h2>
        <p class="source">This PC · administrator PowerShell may be required. Clearing a neighbor entry lets Windows relearn its address.</p>
        <form class="actions" method="post" action="/manage">{form_hidden(token,'flush_dns')}<button class="subtle" type="submit">Clear Windows DNS cache</button></form>
        <form class="actions editor" method="post" action="/manage">{form_hidden(token,'clear_neighbor')}
        <label>Neighbor IP<input name="neighbor_ip" placeholder="192.168.1.50" required></label>
        <label>Interface index<input name="interface_index" type="number" min="1" required></label>
        <button class="subtle" type="submit">Clear dynamic neighbor</button></form></section>"""
    return form + managed_list("SIEM reference table", "Editable investigation records for expected addresses and device labels.",
                               ("Table", "Key", "Expected value", "Note"), rows, "host-tables", "edit_reference", "delete_reference", token) + cache_tools


def watchlist_workspace(db, query, token):
    edit = editing_row(db, query, "edit_watch", "SELECT id,kind,value,note FROM siem_watchlist WHERE id=?")
    record_id, kind, value, note = edit or (0, "ip", "", "")
    form = f"""<section><h2>{'Edit watchlist entry' if record_id else 'Watch network activity'}</h2>
        <p class="source">Match IP Addresses, MAC Addresses or visible hostnames against newly captured packets.</p>
        <form class="actions editor" method="post" action="/manage">{form_hidden(token,'save_watch',record_id)}
        <label>Match<select name="kind">{options_html([('ip','IP Address'),('mac','MAC Address'),('hostname','DNS / TLS hostname')],kind)}</select></label>
        <label>Value<input name="value" required value="{html.escape(value,quote=True)}"></label>
        <label>Note<input name="note" maxlength="300" value="{html.escape(note,quote=True)}"></label>
        <button type="submit">Save watch</button><a class="refresh" href="/alerts">New watch</a></form></section>"""
    rows = db.execute("SELECT id,kind,value,note FROM siem_watchlist ORDER BY id DESC").fetchall()
    return form + managed_list("Active SIEM watchlist", "Entries used to surface matching traffic in the investigation timeline.",
                               ("Match type", "Value", "Note"), rows, "alerts", "edit_watch", "delete_watch", token)


def freshness_label(timestamp, threshold):
    if not timestamp:
        return "No data", "muted"
    try:
        age = max(0, (datetime.now(timezone.utc) - datetime.fromisoformat(timestamp)).total_seconds())
    except (ValueError, TypeError):
        return "Unknown", "muted"
    if age < threshold:
        return "Current", "online"
    if age < 60:
        return f"{int(age)} sec ago", "warning"
    if age < 3600:
        return f"{int(age // 60)} min ago", "warning"
    return f"{int(age // 3600)} h ago", "warning"


def source_summary(db):
    recent_poll = db.execute("SELECT max(collected_at) FROM router_samples WHERE feed IN ('devices','firewall','broadband')").fetchone()[0]
    gateway_status, gateway_css = freshness_label(recent_poll, 100)
    last_packet = db.execute("SELECT max(time_epoch) FROM siem_packets").fetchone()[0]
    packet_status = "No packets"
    packet_css = "muted"
    detail = "Selected network interface"
    session = db.execute("""
        SELECT interface,interval_seconds,started_at,last_batch_at,ended_at
        FROM siem_capture_sessions ORDER BY started_at DESC LIMIT 1
    """).fetchone()
    if session:
        interface, interval, started_at, batch, ended = session
        packet_status, packet_css = freshness_label(batch or started_at, max(15, interval * 4))
        if ended:
            packet_status, packet_css = "Stopped", "muted"
        elif packet_status == "Current":
            packet_status = "Capturing"
        detail = f"Selected interface · {interval}s capture files"
    elif last_packet:
        packet_status, packet_css = freshness_label(datetime.fromtimestamp(last_packet, timezone.utc).isoformat(), 15)
        if packet_status == "Current":
            packet_status = "Receiving packets"
    protected = db.execute("SELECT max(collected_at) FROM router_samples WHERE feed='packet_filter'").fetchone()[0]
    if protected:
        admin_status, admin_css = freshness_label(protected, 120)
        if admin_status == "Current":
            admin_status = "Verified sample"
    else:
        admin_status, admin_css = "Access code required", "warning"
    cards = (("Gateway polling", gateway_status, gateway_css, "Device inventory, firewall and counters"),
             ("Packet capture", packet_status, packet_css, detail),
             ("Gateway policies", admin_status, admin_css, "Authenticated NAT and packet-filter samples"))
    return '<div class="source-grid">' + "".join(
        f'<div class="source-card"><div><span class="state {css}">{html.escape(status)}</span></div><strong>{title}</strong><small>{html.escape(detail)}</small></div>'
        for title, status, css, detail in cards) + '</div>'


def overview_summary(db):
    cutoff = time.time() - 900
    active, known = db.execute("""
        SELECT COALESCE(sum(CASE WHEN json_extract(d.value,'$.status')='on' THEN 1 ELSE 0 END),0), count(*)
        FROM json_each((SELECT payload FROM router_samples WHERE feed='devices' ORDER BY id DESC LIMIT 1),'$.devices') AS d
    """).fetchone()
    count, dns = db.execute(f"SELECT count(*),COALESCE(sum(CASE WHEN {DNS_QUERY} THEN 1 ELSE 0 END),0) FROM siem_packets WHERE time_epoch>=?", (cutoff,)).fetchone()
    total = db.execute("SELECT count(*) FROM siem_packets").fetchone()[0]
    firewall = db.execute("SELECT json_array_length(payload,'$.entries') FROM router_samples WHERE feed='firewall' ORDER BY id DESC LIMIT 1").fetchone()
    nat = db.execute("SELECT json_array_length(entries) FROM (" + NAT_SOURCE + ") WHERE collected_at IS NOT NULL").fetchone()
    cards = (("Online devices", active if known else None, f"{known} reported records"),
             ("Captured packets", total, f"{count:,} in last 15 min"),
             ("Visible DNS queries", dns, "Last 15 minutes"),
             ("Firewall entries", firewall[0] if firewall else None, "Latest gateway snapshot"),
             ("NAT connections", nat[0] if nat else None, "Latest authenticated snapshot"))
    metrics = '<div class="metrics">' + "".join(
        f'<div class="metric"><span>{label}</span><strong>{f"{value:,}" if value is not None else "—"}</strong><small>{hint}</small></div>'
        for label, value, hint in cards) + '</div>'
    end_minute = int(time.time() // 60)
    first_minute = end_minute - 14
    buckets = dict(db.execute("SELECT CAST(time_epoch/60 AS INTEGER),count(*) FROM siem_packets WHERE time_epoch >= ? GROUP BY 1", (first_minute * 60,)))
    peak = max([buckets.get(bucket, 0) for bucket in range(first_minute, end_minute + 1)] + [0])
    bars = []
    for bucket in range(first_minute, end_minute + 1):
        value = buckets.get(bucket, 0)
        label = datetime.fromtimestamp(bucket * 60).strftime("%H:%M")
        height = max(2, round(100 * value / max(peak, 1)))
        bars.append(f'<div class="bar-slot" title="{label}: {value:,} packets"><div class="chart-bar" style="height:{height}%"></div></div>')
    protocols = db.execute("SELECT protocol,count(*) FROM siem_packets WHERE time_epoch >= ? GROUP BY protocol ORDER BY count(*) DESC LIMIT 6", (cutoff,)).fetchall()
    protocol_rows = "".join(f'<div class="protocol-row"><span>{html.escape(name or "Unknown")}</span><div class="track"><span style="width:{round(100 * packets / max(count,1))}%"></span></div><strong>{packets:,}</strong></div>'
                            for name, packets in protocols)
    if not protocol_rows:
        protocol_rows = '<p class="source">No packets in the last 15 minutes.</p>'
    charts = f"""<div class="analytics-grid"><section class="chart-panel"><h2>Observed traffic</h2><p class="source">Packets per minute · selected capture interface · last 15 minutes</p>
       <div class="chart" role="img" aria-label="Observed traffic per minute, peak {peak} packets">{''.join(bars)}</div>
       <div class="chart-axis"><span>{datetime.fromtimestamp(first_minute*60).strftime('%H:%M')}</span><span>Peak {peak:,}</span><span>{datetime.fromtimestamp(end_minute*60).strftime('%H:%M')}</span></div></section>
       <section class="chart-panel"><h2>Protocol activity</h2><p class="source">Most common observed protocols · last 15 minutes</p><div class="protocol-list">{protocol_rows}</div></section></div>"""
    coverage = ('<div class="scope-note"><strong>Network coverage</strong> · Gateway feeds cover reported home-network devices and connection snapshots. '
                'Packet-level visibility is determined by the selected capture interface. A mirrored or inline network sensor extends that coverage.</div>')
    return metrics + source_summary(db) + coverage + charts


def gateway_access_panel(controller, token):
    if controller is None:
        return "<section id='gateway-session'><h2>Gateway management session</h2><p class='source'>Authenticated access is managed by the SIEM startup command.</p></section>"
    with controller.lock:
        status = controller.status
        active = controller.thread is not None and controller.thread.is_alive()
    css = "online" if status.startswith("Gateway access verified") else "warning"
    if active:
        form = f'<form class="actions" method="post" action="/manage">{form_hidden(token,"disconnect_gateway")}<button class="subtle" type="submit">Disconnect gateway</button></form>'
    else:
        form = f"""<form class="actions" method="post" action="/manage">{form_hidden(token,'connect_gateway')}
                <label>AT&amp;T Device Access Code<input type="password" name="access_code" autocomplete="off" required maxlength="200"></label>
                <button type="submit">Verify and connect gateway</button></form>"""
    return f"""<section id="gateway-session"><h2>Gateway management session</h2><p class="source">Authenticate directly from this dashboard for NAT and gateway firewall configuration samples. The access code stays in the running process.</p>
        <div class="actions"><span class="state {css}">{html.escape(status)}</span></div>{form}</section>"""


def dashboard_server(port=8765, gateway="192.168.1.254", dashboard_admin=False, sealed=None, poller=None, re550=None,
                     setup=None):
    locked_errors = ()
    if sealed is not None or setup is not None:
        from siem_sealed import LockedError
        locked_errors = (LockedError,)
        dashboard_admin = False
    gateway_url = html.escape(f"http://{gateway}", quote=True)
    csrf_token = secrets.token_urlsafe(32)
    dns_slots = threading.BoundedSemaphore(4)
    gateway_admin_controller = DashboardGatewayAdmin(gateway) if dashboard_admin else None
    history_nav = [(name, title) for name, (title, _) in siem_dashboard.PAGES.items()
                   if siem_dashboard.PAGE_PARENTS.get(name, name) == name]

    class Handler(BaseHTTPRequestHandler):
        disable_nagle_algorithm = True

        def write_body(self, body):
            # Large individual writes can stall reads on Windows loopback.
            data = memoryview(body)
            for offset in range(0, len(data), 16 * 1024):
                self.wfile.write(data[offset:offset + 16 * 1024])

        def log_message(self, format, *args):
            if sealed is None and setup is None:
                super().log_message(format, *args)

        def local_host(self):
            allowed = {f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"}
            if not ipaddress.ip_address(self.client_address[0]).is_loopback or self.headers.get("Host", "").lower() not in allowed:
                self.send_error(403, "Use the local dashboard address")
                return False
            return True

        def runtime(self):
            if setup is not None:
                with setup.lock:
                    if setup.settings.get("pending") or setup.settings.get("stage") != "done":
                        return None
                    return setup.history, setup.poller, setup.database
            return sealed, poller, DB

        def do_POST(self):
            if not self.local_host():
                return
            origin = self.headers.get("Origin")
            if origin and origin != "http://" + self.headers["Host"]:
                self.send_error(403, "Use the local dashboard origin.")
                return
            path = urlsplit(self.path).path
            if setup is not None and setup.post(self, path):
                return
            runtime = self.runtime()
            if runtime is None:
                self.send_error(403, "Finish local setup first.")
                return
            sealed, poller, database_path = runtime
            extender = setup.extender() if setup is not None else re550
            gateway_source = setup is not None and setup.settings.get("source") == "gateway"
            history_action = path in ("/history-verdict", "/history-watch")
            workbench_action = sealed is not None and path == "/history-workbench"
            dns_lookup = path == "/reverse-dns"
            connect_re550 = extender is not None and path == "/re550-connect"
            start_poller = (poller is not None or gateway_source) and path == "/history-poller"
            local_action = history_action or start_poller or workbench_action or dns_lookup or connect_re550
            if not local_action and not dashboard_admin:
                self.send_error(403, "Gateway management actions are unavailable.")
                return
            if not local_action and path != "/manage":
                self.send_error(404)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                limit = 1048576 if workbench_action else 8192
                if not 0 < length <= limit or self.headers.get_content_type() != "application/x-www-form-urlencoded":
                    raise ValueError
                values = parse_qs(self.rfile.read(length).decode("utf-8"), keep_blank_values=True)
                fields = {key: entries[0] for key, entries in values.items()}
                if workbench_action and fields.get("action") in ("create-incident", "edit-incident"):
                    fields["alert_ids"] = values.get("alert_ids", [])
            except (ValueError, UnicodeDecodeError):
                self.send_error(400, "Invalid management form")
                return
            if not hmac.compare_digest(fields.get("token", "").encode("utf-8"), csrf_token.encode("utf-8")):
                self.send_error(403, "Invalid form token. Reload the dashboard.")
                return
            if start_poller:
                try:
                    code = fields.get("access_code", "")
                    if gateway_source:
                        setup.authorize_gateway(self, code)
                    else:
                        poller.start(code)
                except ValueError as error:
                    self.render_poller(str(error), active_poller=poller,
                                       needs_code=gateway_source and setup.gateway_needs_code(self))
                    return
                self.send_response(303)
                self.send_header("Location", "/")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                return
            if gateway_source and setup.gateway_needs_code(self):
                self.send_error(403, "Enter the Gateway Device Access Code first.")
                return
            if setup is None and poller is not None and poller.status[0] != "running":
                self.send_json(423, {"message": "Start gateway polling first."})
                return
            if connect_re550:
                try:
                    from siem_re550 import extender_ipv4
                    address = extender_ipv4(fields.get("address", ""))
                    extender.open(address)
                    if setup is not None and setup.settings.get("re550_address") != address:
                        setup.save(re550_address=address)
                except ValueError as error:
                    self.filter_error(str(error))
                    return
                except Exception:
                    self.send_json(503, {"message": "Could not open the local RE550 window."})
                    return
                self.send_response(303)
                self.send_header("Location", "/history-re550")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                return
            if dns_lookup:
                address = public_ip(fields.get("ip", ""))
                if address is None:
                    self.send_json(400, {"message": "Reverse DNS requires a public IP address."})
                    return
                if sealed is not None:
                    try:
                        with sealed.lock:
                            sealed.check_key()
                    except locked_errors as error:
                        self.send_json(423, {"message": str(error)})
                        return
                if not dns_slots.acquire(blocking=False):
                    self.send_json(429, {"message": "DNS lookups are busy. Try again shortly."})
                    return
                try:
                    hostname = socket.gethostbyaddr(str(address))[0].rstrip(".")
                except socket.herror as error:
                    if error.errno not in (1, 4, 11001, 11004):
                        self.send_json(503, {"message": "The DNS lookup did not complete. Try again shortly."})
                        return
                    hostname = None
                except OSError:
                    self.send_json(503, {"message": "The DNS lookup did not complete. Try again shortly."})
                    return
                finally:
                    dns_slots.release()
                self.send_json(200, {"hostname": hostname})
                return
            if workbench_action:
                operation = fields.pop("action", "")
                fields.pop("token", None)
                route = {"incident": "history-incidents", "create-incident": "history-incidents",
                         "edit-incident": "history-incidents", "delete-incident": "history-incidents", "export": "history-audit",
                         "trust": "history-trusted", "untrust": "history-trusted"}.get(operation, "history-rules")
                redirect_values = {}
                if operation == "device-comment":
                    route = fields.pop("return_to", "")
                    if route not in ("history-trusted", "history-timeline", "history-devices"):
                        route = "history-devices"
                    if route == "history-timeline":
                        redirect_values["mac"] = fields.get("mac", "")
                try:
                    result = sealed.edit("workbench", operation, fields)
                except locked_errors as error:
                    self.send_json(423, {"message": str(error)})
                    return
                except (ValueError, sqlite3.Error) as error:
                    message = str(error) if isinstance(error, ValueError) else "Could not save the change."
                    failure = {"create-incident": "Incident Creation Failed", "incident": "Incident Review Failed",
                               "edit-incident": "Incident Edit Failed", "delete-incident": "Incident Deletion Failed",
                               "device-comment": "Device Comment Save Failed"}.get(operation)
                    if failure:
                        try:
                            sealed.vault.append_audit(failure, "The change could not be saved.")
                        except (OSError, sqlite3.Error):
                            pass
                else:
                    if operation == "export":
                        body = result.encode("utf-8-sig")
                        self.send_response(200)
                        self.send_header("Content-Type", "text/csv; charset=utf-8")
                        self.send_header("Content-Disposition", 'attachment; filename="siem-alerts.csv"')
                        self.send_header("Cache-Control", "no-store")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.write_body(body)
                        return
                    message = {"create-incident": "Incident created.", "edit-incident": "Incident updated.",
                               "delete-incident": "Incident deleted.",
                               "device-comment": "Device comment updated."}.get(operation, "Saved.")
                self.send_response(303)
                self.send_header("Location", "/" + route + "?" + urlencode({**redirect_values, "action_result": message}))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                return
            if history_action:
                result = ""
                return_kind = ""
                return_target = ""
                try:
                    uri = database_path.resolve().as_uri() + "?mode=rw"
                    access = closing(sqlite3.connect(uri, uri=True, timeout=5)) if sealed is None else nullcontext()
                    with access as db:
                        if path == "/history-verdict":
                            if fields.get("target"):
                                return_kind, return_target = watch_target(fields["target"])
                            alert_id, verdict = fields.get("alert_id", ""), fields.get("verdict", "")
                            if sealed is None:
                                review_alert(db, alert_id, verdict)
                            else:
                                sealed.edit("verdict", alert_id, verdict)
                            result = f"Alert #{alert_id} marked {siem_dashboard.VERDICTS[verdict]}."
                        else:
                            action = fields.get("action")
                            if action not in ("add", "remove"):
                                raise ValueError("Choose Add Watch or Remove.")
                            try:
                                kind, value = watch_target(fields.get("target", ""))
                                args = (kind, value, action == "add", fields.get("expected", ""))
                                result = (change_watch(db, *args) if sealed is None else sealed.edit("watch", *args))
                            except (ValueError, SystemExit) as error:
                                result = str(error)
                except locked_errors as error:
                    self.send_json(423, {"message": str(error)})
                except ValueError as error:
                    self.send_error(400, str(error))
                except LookupError:
                    self.send_error(404, "Alert ID not found.")
                except sqlite3.Error:
                    self.send_error(503, "Alert history is unavailable. Try again shortly.")
                else:
                    if self.headers.get("Accept") == "application/json":
                        message = re.sub(r"\b[0-9a-fA-F]{12}\b",
                                         lambda match: siem_dashboard.display_mac(match[0]), result)
                        self.send_json(200, {"message": message})
                        return
                    self.send_response(303)
                    params = {"action_result": result}
                    if path == "/history-verdict" and return_target:
                        if return_kind == "mac":
                            params["mac"] = siem_dashboard.display_mac(return_target)
                        else:
                            params["target"] = return_target
                    location = "/history-alerts?" + urlencode(params)
                    self.send_header("Location", location)
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                return
            action = fields.get("action", "")
            page = "acl" if action.endswith("policy") else "alerts" if action.endswith("watch") else "packets" if action == "enrich_recent" else "host-tables"
            try:
                if action in ("connect_gateway", "disconnect_gateway"):
                    page = "acl"
                    if gateway_admin_controller is None:
                        raise ValueError("Gateway access is managed by startup mode.")
                    if action == "connect_gateway":
                        result = gateway_admin_controller.connect(fields.get("access_code", ""))
                    else:
                        result = gateway_admin_controller.disconnect()
                else:
                    with closing(database()) as db:
                        page, result = management_action(db, action, fields, gateway)
            except (ValueError, sqlite3.IntegrityError) as error:
                result = str(error)
            except (OSError, subprocess.SubprocessError, sqlite3.Error) as error:
                detail = (getattr(error, "stderr", None) or str(error)).strip().splitlines()
                result = f"Action could not complete. {detail[0][:220] if detail else type(error).__name__}"
            self.send_response(303)
            self.send_header("Location", f"/{page}?" + urlencode({"result": result}))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

        def send_json(self, status, data):
            body = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.write_body(body)

        def filter_error(self, message):
            if self.headers.get("Accept") == "application/json":
                self.send_json(400, {"message": message})
            else:
                self.send_error(400, message)

        def render_locked(self):
            snapshot = """<div class="stingvault-screen">
                <div class="stingvault-orbit" aria-hidden="true"><div class="stingvault-lock">
                    <div class="stingvault-lock-body"><img src="/stingvault.png" alt="" width="80" height="80"></div>
                </div></div>
                <div class="stingvault-brand">Protected by <strong>StingVault</strong></div>
                <h1>History locked</h1>
                <p class="stingvault-status" role="status">Saved history is currently unavailable.</p>
                <div class="stingvault-progress" aria-hidden="true"><span></span></div>
            </div>"""
            self.render_page("Protected by StingVault", "", "", "", "", snapshot, 30000, sealed_state="locked")

        def render_poller(self, error="", active_poller=None, needs_code=False):
            from siem_setup import gateway_code_help

            state, message = ("waiting", "") if needs_code else (active_poller or poller).status
            if state == "starting":
                contents = f'<p class="poller-progress" role="status">{html.escape(message)}</p>'
            else:
                notice = siem_dashboard.action_toast(error or message)
                address = setup.settings.get("gateway", setup.args.gateway) if setup is not None else gateway
                contents = (f'{notice}<form class="poller-login-form" method="post" action="/history-poller" autocomplete="off">'
                            f'<input type="hidden" name="token" value="{csrf_token}">'
                            '<label for="gateway-code">Device Access Code'
                            '<input id="gateway-code" type="password" name="access_code" maxlength="128" autofocus required></label>'
                            '<button type="submit">Start Polling</button></form>' + gateway_code_help(address))
            title = "Connect your gateway"
            snapshot = (f'<section class="poller-login" aria-labelledby="poller-title">{BRAND}'
                        f'<h1 id="poller-title">{title}</h1><p class="poller-device">AT&amp;T BGW320</p>'
                        f'{contents}<footer class="poller-local">Local dashboard <span>127.0.0.1</span></footer></section>')
            self.render_page(title, "", "", "", "", snapshot, 30000, poll_state=state)

        def do_GET(self):
            if not self.local_host():
                return
            url = urlsplit(self.path)
            assets = {"/favicon.ico": (BRAND_ICON, "image/x-icon"),
                      "/home-siem.ico": (BRAND_ICON, "image/x-icon"),
                      "/stingvault.png": (STINGVAULT_MARK, "image/png")}
            if url.path in assets:
                asset, content_type = assets[url.path]
                try:
                    body = asset.read_bytes()
                except OSError:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Length", str(len(body)))
                if url.path == "/stingvault.png":
                    self.send_header("Cache-Control", "private, max-age=3600")
                self.end_headers()
                self.write_body(body)
                return
            if setup is not None and setup.get(self, url.path):
                return
            runtime = self.runtime()
            if runtime is None:
                setup.redirect(self, "/setup")
                return
            sealed, poller, database_path = runtime
            page = url.path.strip("/") or ("history-overview" if sealed is not None or setup is not None else
                                          ("overview" if dashboard_admin else "history-alerts"))
            query_values = parse_qs(url.query)
            needs_code = setup is not None and setup.gateway_needs_code(self)
            if poller is not None or needs_code:
                state = "waiting" if needs_code else poller.status[0]
                if page == "history-poll-state":
                    self.send_json(200, {"state": state})
                    return
                if state != "running":
                    self.render_poller(active_poller=poller, needs_code=needs_code)
                    return
            if sealed is not None and page == "history-lock-state":
                try:
                    with sealed.read_db():
                        state = "unlocked"
                except locked_errors:
                    state = "locked"
                except sqlite3.Error:
                    state = "locked"
                self.send_json(200, {"state": state})
                return
            if page == "ip-organizations":
                try:
                    values = lookup_organizations(DB.with_name(DATABASE_NAME), query_values.get("ip", [])[:200])
                except sqlite3.Error:
                    self.send_error(503, "Organization data is unavailable.")
                    return
                self.send_json(200, values)
                return
            source = database_path if sealed is None else sealed
            sealed_state = "" if sealed is None else "unlocked"
            if page in ("history-watch-preview", "history-connection-preview"):
                watch = page == "history-watch-preview"
                try:
                    preview = (siem_dashboard.watch_confirmation(source, query_values, csrf_token) if watch
                               else siem_dashboard.connection_preview(source, query_values))
                except locked_errors as error:
                    self.send_json(423, {"message": str(error)})
                    return
                except (ValueError, SystemExit) as error:
                    self.send_error(400, str(error))
                    return
                except sqlite3.Error:
                    self.send_error(503, "Device history is unavailable.")
                    return
                except LookupError as error:
                    self.send_error(404, str(error))
                    return
                nav = self.nav_links(history_nav, "history-alerts" if watch else "history-connections")
                self.render_page("Confirm Watch" if watch else "Connection Preview", "", nav, "", "", preview,
                                 30000, sealed_state=sealed_state)
                return
            if page in siem_dashboard.PAGES:
                try:
                    form, snapshot, pull_status = siem_dashboard.read_page(
                        source, page, query_values, csrf_token,
                        can_connect_re550=(setup.extender() if setup is not None else re550) is not None,
                        re550_address=setup.settings.get("re550_address", "") if setup is not None else "",
                        audit_limit=setup.audit_limit if setup is not None else siem_dashboard.DEFAULT_AUDIT_LIMIT)
                except locked_errors:
                    self.render_locked()
                    return
                except ValueError as error:
                    self.filter_error(str(error))
                    return
                except sqlite3.OperationalError:
                    self.send_error(503, "Gateway history is unavailable. Try again shortly.")
                    return
                nav = self.nav_links(history_nav + ([("overview", "Legacy overview")] if sealed is None else []), page)
                self.render_page(*siem_dashboard.PAGES[page], nav, form, "", snapshot, 30000,
                                 pull_status, sealed_state)
                return
            if sealed is not None:
                self.send_error(404)
                return
            if page == "firewall-saved":
                page = "firewall"
            filters = {name: query_values.get(name, [""])[0].strip()[:100]
                       for name in ("ip", "protocol", "port", "hostname", "mac")}
            if page not in PANELS:
                self.send_error(404)
                return
            if filters["port"] and (not filters["port"].isascii() or
                                    not filters["port"].isdecimal() or
                                    int(filters["port"]) > 65535):
                self.filter_error("Enter a port from 0 to 65535.")
                return
            if filters["mac"]:
                try:
                    filters["mac"] = valid_mac(filters["mac"])
                except ValueError:
                    self.filter_error("Enter a complete MAC address.")
                    return
            window = query_values.get("window", ["15m"])[0]
            if window not in TIME_WINDOWS:
                window = "15m"
            duration = TIME_WINDOWS[window][0]
            filters["window"] = window
            filters["since"] = time.time() - (3600 if page == "alerts" else duration) if duration or page == "alerts" else 0
            with closing(database()) as db:
                freshness = ""
                device_choices = []
                workspace = ""
                metrics = ""
                if page == "acl":
                    device_choices = db.execute("""
                        SELECT json_extract(d.value,'$.ip_address'), json_extract(d.value,'$.name')
                        FROM json_each((SELECT payload FROM router_samples WHERE feed='devices' ORDER BY id DESC LIMIT 1), '$.devices') AS d
                        WHERE json_extract(d.value,'$.ip_address') != ''
                        ORDER BY json_extract(d.value,'$.status') DESC, json_extract(d.value,'$.name')
                    """).fetchall()
                    workspace = policy_workspace(db, query_values, csrf_token, query_values.get("source_ip", [""])[0].strip()[:100])
                elif page == "host-tables":
                    workspace = reference_workspace(db, query_values, csrf_token)
                elif page == "alerts":
                    workspace = watchlist_workspace(db, query_values, csrf_token)
                elif page == "overview":
                    metrics = overview_summary(db)
                if page in ("overview", "packets"):
                    latest = db.execute("SELECT datetime(max(time_epoch),'unixepoch','localtime') FROM siem_packets").fetchone()[0]
                    message = f"Latest captured packet · {latest} local time" if latest else "Waiting for captured packets"
                    freshness = f'<p class="capture-freshness">{html.escape(message)}</p>'
                    if page == "packets":
                        freshness += '<div class="scope-note">Packet scope · selected capture interface. Gateway-wide connection samples are available under Gateway flows when the BGW320 exposes them. Hostnames appear only when protocol fields are visible.</div>'
                elif page == "connections":
                    freshness = '<div class="scope-note">Gateway scope · NAT connection snapshots report available source/destination addresses, ports and states across the gateway. Sample times are poll times.</div>'
                elif page == "network":
                    freshness = ('<div class="scope-note"><strong>BGW320 data only</strong> · The gateway integration exposes the NAT table '
                                 'and device MAC/IP inventory. Router ARP and DNS tables are unavailable through the current integration.</div>')
                sections = []
                for title, query in PANELS[page]:
                    source, empty = PANEL_INFO[title]
                    if page in ("packets", "connections") and any(filters[name] for name in ("ip", "protocol", "port", "hostname", "mac")):
                        empty = "No records match these filters. Clear or change the filters. " + empty
                    sections.append(table(db, title, query, source, empty,
                                          filters if page in ("packets", "connections", "alerts") else ()))
                sections = "".join(sections)
            controls = ""
            if page == "acl":
                source_ip = query_values.get("source_ip", [""])[0].strip()[:100]
                choices = "".join(f'<option value="{html.escape(str(ip), quote=True)}">{html.escape(str(name or ip))}</option>'
                                  for ip, name in device_choices)
                preview = ""
                if source_ip:
                    try:
                        target = internet_block_preview(source_ip, gateway)
                        preview = f"""<div class="notice" role="status"><strong>Outbound drop rule preview · apply in the gateway</strong>
                            <div>Source IP: {html.escape(target)}</div><div>Destination: Any · Protocol: Any · Egress: WAN · Action: Drop</div>
                            <div>Remove or disable the corresponding gateway rule to restore internet access.</div></div>"""
                    except ValueError as error:
                        preview = siem_dashboard.action_toast(str(error))
                controls = f"""
                    <section><h2>Prepare a device internet ban</h2>
                    <p class="source">BGW320 gateway · preview an outbound drop rule matching the device's source IP, then apply the rule in the router interface.</p>
                    <form class="actions" method="get" action="/acl" aria-label="Prepare gateway source-IP rule">
                    <label>Device source IPv4 or IPv6 address <input name="source_ip" list="gateway-devices" required placeholder="192.168.1.50" value="{html.escape(source_ip, quote=True)}"></label>
                    <datalist id="gateway-devices">{choices}</datalist>
                    <button type="submit">Preview rule</button></form>{preview}
                    <div class="actions"><a class="refresh" href="{gateway_url}/cgi-bin/packetfilter.ha" target="_blank" rel="noopener noreferrer">Open BGW320 packet filter</a>
                    <a class="refresh" href="https://www.att.com/device-support/article/132125/at%26t/bgw320/" target="_blank" rel="noopener noreferrer">Block an entire device in Smart Home Manager</a></div></section>
                    <section><h2>Gateway Wi-Fi access control</h2>
                    <p class="source">BGW320 · manage MAC access rules in the gateway interface.</p>
                    <div class="actions"><a class="refresh" href="{gateway_url}/cgi-bin/wmacauth.ha" target="_blank" rel="noopener noreferrer">Gateway Wi-Fi MAC filtering</a></div></section>
                """
            controls += workspace
            if not dashboard_admin:
                controls = ('<p class="scope-note">Existing views show saved data. '
                            'Collection and management controls are unavailable here. '
                            'Run python siem_history.py --status to check gateway history.</p>')
            if dashboard_admin and page in ("acl", "connections"):
                controls = gateway_access_panel(gateway_admin_controller, csrf_token) + controls
            elif dashboard_admin and page == "packets":
                controls = (f'<form class="capture-action" method="post" action="/manage">{form_hidden(csrf_token,"enrich_recent")}'
                            '<button class="subtle" type="submit">Enrich recent saved captures</button>'
                            '<span class="source-inline">Extract visible hostnames and DNS answers from up to 12 previously imported capture files.</span></form>')
            result = query_values.get("result", [""])[0][:500]
            if result:
                controls = siem_dashboard.action_toast(result) + controls
            ip_filter = ""
            if page in ("packets", "connections"):
                inputs = []
                fields = [("ip", "IP Address", "192.168.1.10"), ("protocol", "Protocol", "TCP, DNS, TLSv1.3"), ("port", "Port", "443")]
                if page == "packets":
                    fields += [("hostname", "Hostname contains", "youtube.com"), ("mac", "MAC Address", "aa:bb:cc:dd:ee:ff")]
                for name, label, placeholder in fields:
                    attrs = 'type="text" inputmode="numeric"' if name == "port" else 'type="text"'
                    inputs.append(f'<label>{label}<input {attrs} name="{name}" '
                                  f'placeholder="{placeholder}" value="{html.escape(filters[name], quote=True)}"></label>')
                window_input = ""
                if page == "packets":
                    window_input = f'<label>Time range<select name="window">{options_html([(key, value[1]) for key,value in TIME_WINDOWS.items()],window)}</select></label>'
                form = (f'<form class="tool-form" aria-label="Traffic filters" method="get" action="/{page}" data-update="filter">' + "".join(inputs) + window_input +
                        f'<button type="submit">Apply Filters</button><a class="refresh" href="/{page}">Clear All Filters</a></form>')
                active = [(label, filters[name]) for name, label, _ in fields if filters[name]]
                if page == "packets" and window != "15m":
                    active.append(("Time range", TIME_WINDOWS[window][1]))
                ip_filter = siem_dashboard.filter_toolbar(form, active)
            labels = {"overview": "Overview", "devices": "Devices",
                      "firewall": "Firewall", "packets": "Packets & DNS",
                      "connections": "Gateway flows", "alerts": "Alerts & watchlist",
                      "network": "Router tables", "host-tables": "PC & capture tables", "acl": "Gateway ACLs"}
            order = ("overview", "packets", "connections", "devices", "alerts", "network", "acl")
            descriptions = {"overview": "Live network visibility and security activity", "packets": "Inspect packets and readable domain evidence",
                            "connections": "Explore connection metadata reported by the gateway", "devices": "Monitor the BGW320 device inventory",
                            "alerts": "Investigate observed events and watchlist matches", "firewall": "Review gateway firewall log entries",
                            "network": "Connection and device tables reported by the BGW320",
                            "host-tables": "Windows caches, packet observations and SIEM reference entries",
                            "acl": "Prepare access policies and review authenticated gateway configuration"}
            refresh_ms = PACKET_REFRESH_MS if page in ("overview", "packets") else 30000
            nav = self.nav_links(history_nav + [(name, labels[name]) for name in order], page)
            self.render_page(labels[page], descriptions[page], nav, ip_filter, controls,
                             freshness + metrics + sections, refresh_ms)

        def nav_links(self, links, page):
            page = siem_dashboard.PAGE_PARENTS.get(page, page)
            return "".join(
                f'<a href="/{name}" aria-current="{"page" if page == name else "false"}">{label}</a>'
                for name, label in links
            )

        def render_page(self, title, description, nav, ip_filter, controls, snapshot, refresh_ms, pull_status="",
                        sealed_state="", poll_state=""):
            if setup is None and poller is not None and not poll_state:
                poll_state = "running"
            settings_nav = ('<nav class="sidebar-settings" aria-label="Settings"><a href="/setup">Settings</a></nav>'
                            if setup is not None and sealed_state != "locked" and poll_state in ("", "running") else "")
            nonce = secrets.token_urlsafe(24)
            body = f"""<!doctype html><html lang="en"><meta charset="utf-8">
                <meta name="viewport" content="width=device-width, initial-scale=1">
                <link rel="icon" href="/home-siem.ico">
                {'<link rel="preload" href="/stingvault.png" as="image">' if sealed_state else ''}
                <title>{title} · Home SIEM</title>
                <script nonce="{nonce}">
                let vaultArrival;
                if ({json.dumps(sealed_state)} === 'unlocked') {{
                    try {{
                        const saved = JSON.parse(sessionStorage.getItem('stingvault-arrival'));
                        sessionStorage.removeItem('stingvault-arrival');
                        if (saved?.path === location.pathname && Date.now() - saved.time < 5000 &&
                            !matchMedia('(prefers-reduced-motion: reduce)').matches) {{
                            vaultArrival = saved;
                            document.documentElement.classList.add('vault-arriving');
                        }}
                    }} catch {{}}
                }}
                </script>
                <style>
                :root{{color-scheme:dark;--bg:#080e17;--surface:#101b29;--line:#233247;
                      --text:#e8f0fa;--muted:#93a6ba;--accent:#4ce0c3;--blue:#76b6ff;--warn:#f2c579}}
                *{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);
                    font:14px/1.5 "Segoe UI",system-ui,sans-serif}}
                .layout{{min-height:100vh;display:grid;grid-template-columns:224px minmax(0,1fr)}}
                aside{{position:sticky;top:0;height:100vh;padding:28px 16px;background:#0b1420;border-right:1px solid var(--line);display:flex;flex-direction:column;overflow-y:auto}}
                .brand{{display:flex;align-items:center;gap:12px;font-size:18px;font-weight:750;margin:0 8px 34px}}
                aside>.brand{{margin-bottom:7px}}
                .creator-credit{{margin:0 8px 19px;color:var(--text);font-size:14px;font-weight:650}}
                .creator-credit a{{color:inherit;text-decoration:underline;text-underline-offset:3px}}
                .mark{{width:34px;height:34px;flex:none;display:grid;place-items:center;border:1px solid #307368;
                    border-radius:10px;background:linear-gradient(145deg,#1a4544,#0d232c);color:#70efd4}}
                .mark i{{position:relative;width:55%;height:61%;background:currentColor;
                    clip-path:polygon(50% 0,96% 17%,96% 59%,85% 75%,50% 100%,15% 75%,4% 59%,4% 17%)}}
                .mark i::after{{content:"";position:absolute;inset:24% 22% 30%;background:#113138;
                    clip-path:polygon(0 48%,28% 48%,41% 0,62% 78%,74% 48%,100% 48%,100% 66%,82% 66%,57% 100%,42% 43%,37% 66%,0 66%)}}
                .sidebar-foot{{margin-top:auto;border-top:1px solid var(--line);padding:16px 10px 0;color:var(--muted);font-size:11px;line-height:1.9}}
                .sidebar-foot strong{{display:block;color:var(--accent);font-size:12px}}
                .sidebar-settings{{margin-top:auto;padding-top:12px;border-top:1px solid var(--line)}}
                .sidebar-settings a{{display:block;color:var(--text);font-weight:650}}
                .sidebar-settings+.sidebar-foot{{margin-top:0;border-top:0;padding-top:7px}}
                #gateway-pulls{{margin:14px 0;padding:8px;background:var(--surface);border:1px solid var(--line);
                    border-radius:8px;color:var(--muted);font-size:11px;line-height:1.4}}
                .pull-entry strong{{color:var(--text)}}
                .pull-entry + .pull-entry{{margin-top:6px}}
                .pull-gap{{display:block;color:var(--warn);overflow-wrap:anywhere}}
                .pull-complete{{margin-top:8px;padding-top:6px;border-top:1px solid var(--line);font-size:11px}}
                nav{{display:grid;gap:5px}}nav a{{padding:11px 13px;border-radius:7px;
                    text-decoration:none;color:var(--muted);white-space:nowrap}}
                nav a:hover,nav a[aria-current=page]{{color:var(--accent);background:#153038}}
                nav a[aria-current=page]{{box-shadow:inset 3px 0 0 var(--accent);font-weight:650}}
                main{{min-width:0;width:100%;max-width:1720px;margin:0 auto;padding:28px clamp(16px,3.5vw,44px) 42px}}
                header{{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:25px}}
                h1{{font-size:clamp(26px,3vw,36px);letter-spacing:-.045em;margin:0;font-weight:720}}
                .subtitle{{margin:4px 0 0;color:var(--muted);font-size:13px}}
                .request-busy{{position:fixed;top:16px;left:50%;transform:translateX(-50%);z-index:30;
                    display:flex;align-items:center;gap:9px;padding:9px 14px;border:1px solid #36576b;
                    border-radius:9px;background:#14263a;color:#c8f4ed;box-shadow:0 6px 20px #0006}}
                dialog .request-busy{{position:sticky;top:0;left:auto;transform:none;margin:0 0 10px}}
                .request-busy[hidden]{{display:none}}
                .request-busy::before,.poller-progress::before{{content:"";display:inline-block;width:13px;height:13px;
                    border:2px solid #456277;border-top-color:#6ce2d3;border-radius:50%;flex:none;animation:request-spin .75s linear infinite}}
                .poller-progress::before{{margin-right:8px;vertical-align:middle}}
                button:disabled{{opacity:.55;cursor:wait}}
                @keyframes request-spin{{to{{transform:rotate(360deg)}}}}
                @media(prefers-reduced-motion:reduce){{.request-busy::before,.poller-progress::before{{animation:none}}}}
                input::placeholder,textarea::placeholder{{color:var(--muted);opacity:1}}
                .header-actions{{display:flex;gap:8px;align-items:center;flex-wrap:wrap;justify-content:flex-end}}
                h2{{font-size:16px;font-weight:680;margin:0;padding:16px 18px 4px;letter-spacing:-.015em}}
                .source{{color:var(--muted);font-size:12px;margin:0;padding:0 18px 13px}}
                .refresh-status{{color:var(--muted);font-size:11px;white-space:nowrap}}
                #snapshot{{overflow-anchor:none}}
                .history-pagination{{display:flex;flex-wrap:wrap;align-items:center;gap:6px;margin:12px 0;position:relative}}
                .history-pagination .refresh,.history-pagination button,.history-pagination input{{
                    display:inline-flex;align-items:center;justify-content:center;height:36px;min-width:36px;margin:0;padding:0 10px;line-height:1}}
                .history-pagination [aria-current=page]{{color:var(--accent);border-color:var(--accent);cursor:default}}
                .history-pagination summary::-webkit-details-marker{{display:none}}
                .history-pagination form{{display:none;grid-auto-flow:column;align-items:center;gap:8px;position:absolute;
                    left:0;top:calc(100% + 6px);z-index:2;padding:8px;background:var(--surface);border:1px solid var(--line);border-radius:7px}}
                .history-pagination details[open] form{{display:grid}}
                .history-pagination input{{width:6em}}
                .alert-review{{display:flex;gap:6px;align-items:center}}
                .verdict-badge{{display:inline-flex;align-items:center;min-height:23px;padding:2px 7px;border:1px solid;
                    border-radius:5px;white-space:nowrap;font-size:11px;font-weight:700}}
                .verdict-real{{color:#ffd0c9;background:#422522;border-color:#754039}}
                .verdict-false-alarm{{color:#a7f4df;background:#15352e;border-color:#2e6253}}
                .verdict-unreviewed{{color:#ffdf9a;background:#392e20;border-color:#655033}}
                .firewall-cards{{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin-bottom:16px}}
                .firewall-card{{min-width:0;min-height:124px;padding:14px 16px;background:var(--surface);
                    border:1px solid var(--line);border-top:3px solid var(--card-state);border-radius:9px}}
                .firewall-card h2{{margin:0 0 5px;padding:0;font-size:14px}}
                .firewall-card strong{{display:block;font-size:24px;color:var(--card-state);line-height:1.15}}
                .firewall-card dl{{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:3px 8px;
                    margin:12px 0 0;color:var(--muted);font-size:11px}}
                .firewall-card dd{{margin:0;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}}
                .firewall-gap-reason{{color:var(--card-state);font-size:12px;margin:8px 0 0;overflow-wrap:anywhere}}
                .firewall-ok{{--card-state:#69dfbf}}
                .firewall-gap{{--card-state:#f2c579}}
                .firewall-waiting{{--card-state:#a3adbd}}
                @media(max-width:980px){{.firewall-cards{{grid-template-columns:repeat(2,minmax(0,1fr))}}}}
                @media(max-width:440px){{.firewall-cards{{grid-template-columns:minmax(0,1fr)}}}}
                .address-list{{margin:0;padding:0;list-style:none}}
                .address-list li + li{{margin-top:6px}}
                .address-list small{{display:block;color:var(--muted)}}
                .ip-organization{{display:block;margin-top:2px;color:var(--muted);font:11px/1.35 "Segoe UI",system-ui,sans-serif;
                    white-space:normal;overflow-wrap:anywhere}}
                .ip-organization[hidden]{{display:none}}
                .alert-evidence{{width:min(960px,calc(100vw - 28px));max-height:86vh;overflow:auto;
                    white-space:normal;overflow-wrap:anywhere;padding:18px 20px;color:var(--text);
                    background:var(--surface);border:1px solid #30465d;border-radius:11px}}
                .alert-evidence::backdrop{{background:#040a14b8}}
                .evidence-heading{{display:flex;align-items:center;justify-content:space-between;gap:14px;margin-bottom:14px}}
                .evidence-columns{{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:24px}}
                .evidence-addresses{{border-left:1px solid var(--line);padding-left:24px}}
                .alert-evidence .evidence-columns > div > h3:first-child{{margin-top:0}}
                .evidence-addresses input[type=search]{{max-width:100%}}
                @media(max-width:620px){{
                    .evidence-columns{{grid-template-columns:minmax(0,1fr);gap:18px}}
                    .evidence-addresses{{border-left:0;padding-left:0;border-top:1px solid var(--line);padding-top:16px}}
                }}
                .alert-evidence h2{{padding:0;font-size:19px}}
                .alert-evidence h3{{font-size:14px;margin:16px 0 6px}}
                .alert-evidence dl{{display:grid;grid-template-columns:minmax(100px,1fr) minmax(0,2fr);gap:5px 12px;margin:0}}
                .alert-evidence dt{{color:var(--muted)}}
                .alert-evidence dd{{margin:0}}
                .alert-evidence ul{{list-style:none;margin:0;padding:0}}
                .alert-evidence li{{padding:10px 0;border-top:1px solid var(--line)}}
                .watch-actions{{display:flex;align-items:center;gap:6px}}
                .watch-actions form{{display:flex;margin:0}}
                .watch-actions button{{display:inline-flex;align-items:center;justify-content:center;height:36px;margin:0;padding:0 11px}}
                .action-toast{{position:fixed;top:16px;left:50%;transform:translateX(-50%);z-index:10;
                    width:max-content;max-width:calc(100vw - 32px);margin:0;padding:10px 14px;overflow-wrap:anywhere;
                    color:var(--text);background:#153038;border:1px solid #286356;border-radius:8px;
                    box-shadow:0 6px 20px #0006;pointer-events:none;animation:action-toast-fade 4s forwards}}
                @keyframes action-toast-fade{{0%,82%{{opacity:1}}100%{{opacity:0;visibility:hidden}}}}
                @media(prefers-reduced-motion:reduce){{.action-toast{{animation-timing-function:step-end}}}}
                .alert-evidence a.refresh{{display:inline-block}}
                #watch-confirmation .evidence-columns{{grid-template-rows:minmax(0,1fr);max-height:min(55dvh,520px);overflow:hidden}}
                #watch-confirmation .evidence-columns > div{{min-height:0;overflow:auto;overscroll-behavior:contain;padding-right:8px}}
                #watch-confirmation .evidence-addresses > p:first-of-type{{color:var(--muted);margin:0 0 8px}}
                @media(max-width:620px){{
                    #watch-confirmation .evidence-columns{{grid-template-rows:auto auto;overflow:auto}}
                    #watch-confirmation .evidence-columns > div{{overflow:visible}}
                }}
                .watch-confirm-actions{{display:flex;justify-content:flex-end;align-items:center;gap:8px;
                    margin-top:18px;padding-top:12px;border-top:1px solid var(--line)}}
                .watch-confirm-actions form{{margin:0}}
                .watch-confirm-actions .confirm-remove{{background:#a83737;border-color:#d26464;color:#fff}}
                .watch-confirm-actions .confirm-add{{background:#42d2bb;border-color:#42d2bb;color:#071e24}}
                .capture-freshness{{color:var(--muted);font-size:12px;margin:0 0 12px;font-variant-numeric:tabular-nums}}
                .scope-note{{border:1px solid #2c455b;background:#101e2c;border-radius:9px;font-size:12px;color:#adbeda;padding:12px 15px;margin:0 0 16px;line-height:1.55}}
                .metrics{{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:12px;margin-bottom:16px}}
                .metric,.source-card,section{{background:var(--surface);border:1px solid var(--line);border-radius:11px}}
                .metric{{padding:17px 16px;min-height:114px}}.metric span{{color:var(--muted);display:block;font-size:12px}}
                .metric strong{{font-size:clamp(20px,2.4vw,29px);display:block;margin:7px 0 2px;color:var(--text);font-variant-numeric:tabular-nums;letter-spacing:-.04em}}
                .metric small,.source-card small{{display:block;color:var(--muted);font-size:11px}}
                .source-grid{{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin-bottom:16px}}
                .source-card{{padding:14px 16px}}.source-card strong{{display:block;font-size:15px;margin:7px 0 3px}}
                .state,.protocol{{display:inline-flex;align-items:center;gap:5px;padding:3px 8px;border-radius:5px;background:#1b3041;font-size:11px;font-weight:650;color:var(--blue);white-space:nowrap}}
                .state.online{{color:var(--accent);background:#12342f}}.state.warning{{color:var(--warn);background:#3c3020}}.state.muted{{color:var(--muted);background:#233041}}
                .analytics-grid{{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(0,1fr);gap:12px;margin-bottom:18px}}
                .chart-panel{{margin:0;min-width:0;overflow:hidden}}.chart{{height:146px;display:flex;align-items:flex-end;gap:6px;padding:16px 18px 0}}
                .bar-slot{{height:100%;flex:1;min-width:0;display:flex;align-items:flex-end;border-bottom:1px solid #314359}}
                .chart-bar{{width:100%;border-radius:3px 3px 0 0;background:linear-gradient(180deg,#5febd0,#167d83)}}
                .chart-axis{{display:flex;justify-content:space-between;margin:8px 18px 14px;color:var(--muted);font-size:11px;font-variant-numeric:tabular-nums}}
                .protocol-list{{padding:9px 18px 17px;display:grid;gap:12px}}
                .protocol-row{{display:grid;grid-template-columns:86px 1fr 56px;gap:12px;align-items:center;font-size:12px}}.protocol-row strong{{text-align:right;font-weight:600;font-variant-numeric:tabular-nums}}
                .track{{height:8px;background:#1b2b3e;border-radius:4px;overflow:hidden}}.track span{{display:block;height:100%;background:var(--blue);border-radius:4px}}
                section{{margin:14px 0;overflow:hidden}}.scroll{{overflow:auto;max-height:490px;scrollbar-color:#33485e #172335;scrollbar-width:thin}}
                table{{border-collapse:collapse;width:100%;text-align:left;font-variant-numeric:tabular-nums}}
                th,td{{padding:10px 13px;border-top:1px solid var(--line);vertical-align:top;white-space:nowrap}}
                th{{position:sticky;top:0;z-index:1;background:#17263a;color:#aebfd3;font-size:11px;text-transform:uppercase;letter-spacing:.035em;font-weight:650}}
                tbody tr:nth-child(even){{background:#111f30}}tbody tr:hover{{background:#1a3043}}
                td.col-frame,td.col-src_port,td.col-dst_port,td.col-source_port,td.col-destination_port,td.col-bytes,td.col-samples{{text-align:right}}
                button.copy-address{{display:inline-grid;place-items:center;width:22px;height:21px;margin-left:5px;
                    padding:0;vertical-align:middle;border:1px solid #30465d;border-radius:5px;background:#14263a;color:var(--muted)}}
                button.copy-address::before{{content:"";width:8px;height:9px;border:1px solid currentColor;
                    border-radius:2px;box-shadow:-2px -2px 0 -1px #14263a,-3px -3px 0 -1px currentColor}}
                @media(hover:hover){{button.copy-address{{opacity:0}}td:hover button.copy-address,dd:hover button.copy-address,
                    li:hover button.copy-address,button.copy-address:focus-visible{{opacity:1}}}}
                .reverse-dns{{display:block;margin-top:4px;line-height:1.35;font-size:11px;color:var(--muted)}}
                button.reverse-dns-button{{border:0;padding:0;background:none;color:var(--blue);font-size:11px;text-align:left}}
                .reverse-dns output{{display:block;overflow-wrap:anywhere;color:var(--text)}}
                td.col-ip,td.col-source_ip,td.col-destination_ip,td.col-src_ip,td.col-dst_ip,td.col-mac,td.col-local_time{{font-family:Consolas,"Cascadia Mono",monospace;font-size:12px}}
                td.col-reason,td.col-name,td.col-domain,td.col-hostname,td.col-summary,td.col-payload,td.col-rule_description,td.wrap-cell{{white-space:normal;overflow-wrap:anywhere;min-width:12ch;max-width:42ch}}
                [data-panel="Detection History"] :is(th,td){{padding:9px}}
                [data-panel="Detection History"] td.wrap-cell{{min-width:0;overflow-wrap:normal;font-size:13px}}
                [data-panel="Detection History"] td:is(:nth-child(4),:nth-child(6)){{white-space:nowrap}}
                [data-panel="Detection History"] .alert-review{{margin:0;flex-wrap:nowrap}}
                [data-panel="Detection History"] button{{font-size:12px;white-space:nowrap}}
                td.col-summary{{min-width:18ch;max-width:32ch;color:#afc0d3;font-size:12px}}
                td.col-details summary{{white-space:nowrap}}
                .cell-link{{color:var(--blue);text-decoration:none}}.cell-link:hover{{text-decoration:underline}}
                td.empty{{white-space:normal;color:var(--muted);padding:20px 16px}}
                summary{{cursor:pointer;color:var(--accent);white-space:normal;font-weight:600}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;width:clamp(240px,35vw,520px);max-width:65vw;margin:9px 0 0;color:var(--text);font:12px/1.6 Consolas,monospace;background:#0a1522;border:1px solid var(--line);border-radius:7px;padding:11px}}
                form{{margin-bottom:16px;display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end}}
                form label{{display:grid;gap:5px;color:var(--muted);font-size:11px;font-weight:600}}
                form input{{width:165px}}form input[name=port]{{width:78px}}form input[name=mac]{{width:150px}}
                .query-tools{{display:flex;align-items:center;flex-wrap:wrap;gap:8px;margin:0 0 12px;padding:8px 0;
                    border-bottom:1px solid var(--line)}}
                .query-tools.watchlist-tools{{display:grid;grid-template-columns:max-content max-content minmax(0,1fr);
                    justify-items:start;margin:0;padding:0 16px 12px;border:0}}
                .watchlist-tools .tool-disclosure,.watchlist-tools .tool-disclosure::details-content{{display:contents}}
                .watchlist-tools summary,.watchlist-tools .filter-token{{grid-row:1}}
                .watchlist-tools [data-key="watch-search"] summary{{grid-column:1}}
                .watchlist-tools [data-key="watch-add"] summary{{grid-column:2}}
                .watchlist-tools .filter-token{{grid-column:3}}
                .watchlist-tools .tool-form{{grid-column:1/-1;grid-row:2;justify-self:stretch}}
                .tool-disclosure{{min-width:0}}
                .tool-disclosure summary{{display:inline-flex;align-items:center;gap:8px;min-height:34px;
                    padding:5px 10px;color:var(--text);background:#111f31;border:1px solid var(--line);border-radius:7px;
                    font-size:12px;list-style:none}}
                .tool-disclosure summary::-webkit-details-marker{{display:none}}
                .tool-disclosure summary::after{{content:"";width:5px;height:5px;border:solid var(--muted);
                    border-width:0 1px 1px 0;transform:translateY(-2px) rotate(45deg)}}
                .tool-disclosure[open] > summary::after{{transform:translateY(1px) rotate(225deg)}}
                .tool-disclosure[open]{{flex:1 0 100%}}
                .tool-count{{font-size:11px;color:var(--accent);background:#153038;border-radius:5px;padding:0 5px}}
                .filter-token{{max-width:100%;padding:4px 8px;border:1px solid var(--line);border-radius:6px;
                    color:var(--text);font-size:11px;overflow-wrap:anywhere}}
                .filter-token span{{color:var(--muted);margin-right:3px}}
                .tool-link{{margin-left:auto;padding:4px 2px;color:var(--muted);background:none;border:0;font-size:12px;font-weight:500}}
                .tool-link:hover{{color:var(--text)}}
                .tool-form{{display:none;gap:10px;margin:8px 0 2px;padding:12px;border:1px solid var(--line);
                    border-radius:8px;background:#0c1725}}
                .tool-disclosure[open] > .tool-form{{display:flex}}
                .tool-form input,.tool-form select{{max-width:100%}}
                .tool-form button,.tool-form .refresh{{font-size:12px}}
                .poller-gate{{display:grid;grid-template-columns:minmax(0,1fr);place-items:safe center center;
                    min-height:100vh;min-height:100dvh;padding:clamp(14px,3vw,28px);
                    background:radial-gradient(ellipse at 50% 20%,#142b38,transparent 64%),#080e17}}
                .poller-gate aside,.poller-gate main>header,.poller-gate #page-tools{{display:none}}
                .stingvault-locked{{position:relative;display:grid;grid-template-columns:minmax(0,1fr);place-items:center;
                    min-height:100dvh;padding:32px 20px;color:#ffe9ef}}
                .stingvault-locked::before{{content:"";position:absolute;inset:0;background:
                    radial-gradient(ellipse at 50% 38%,#3d1220,transparent 59%),#10090e;transition:opacity 760ms ease}}
                .stingvault-locked main{{position:relative}}
                .stingvault-locked.is-leaving::before{{opacity:0}}
                .stingvault-locked.is-leaving .stingvault-screen>:not(.stingvault-orbit){{opacity:0;transition:opacity 600ms ease}}
                .stingvault-locked.is-leaving .stingvault-orbit::before,
                .stingvault-locked.is-leaving .stingvault-lock-body::before,
                .stingvault-locked.is-leaving .stingvault-lock::before{{opacity:0;transition:opacity 560ms ease}}
                .vault-arriving .layout{{opacity:0;pointer-events:none;will-change:opacity}}
                .vault-arriving .brand .mark{{visibility:hidden}}
                .vault-travel-mark{{position:fixed;z-index:20;pointer-events:none;display:grid;place-items:center;
                    transform-origin:top left;will-change:transform}}
                .vault-travel-mark>*{{grid-area:1 / 1}}
                .vault-travel-mark img{{width:100%;height:100%;object-fit:contain}}
                .vault-travel-mark .mark{{width:100%;height:100%;margin:0}}
                .stingvault-locked aside,.stingvault-locked main>header,.stingvault-locked #page-tools{{display:none}}
                .stingvault-locked main{{max-width:600px;margin:0;padding:0}}
                .stingvault-screen{{text-align:center}}
                .stingvault-orbit{{position:relative;display:grid;place-items:center;width:clamp(180px,37vw,260px);
                    aspect-ratio:1;margin:0 auto 30px}}
                .stingvault-orbit::before,.stingvault-lock-body::before{{content:"";position:absolute;inset:0}}
                .stingvault-orbit::before{{border:1px solid #672a3a;border-radius:50%;
                    background:radial-gradient(circle,#51192c,transparent 66%);box-shadow:0 0 0 13px #72223a18}}
                .stingvault-lock{{position:relative;width:126px;height:142px}}
                .stingvault-lock::before{{content:"";position:absolute;top:0;left:28px;width:70px;height:70px;
                    border:9px solid #ff8299;border-bottom:0;border-radius:44px 44px 0 0;
                    box-shadow:0 -8px 26px #ef365b30}}
                .stingvault-lock-body{{position:absolute;inset:49px 0 0;display:grid;place-items:center}}
                .stingvault-lock-body::before{{
                    border:2px solid #ef6885;border-radius:19px;background:linear-gradient(150deg,#5b2034,#250e1a);
                    box-shadow:0 12px 32px #10050b80,inset 0 1px #ff82995e}}
                .stingvault-lock-body img{{position:relative;height:72px;width:72px;object-fit:contain}}
                .stingvault-brand{{color:#dbaab6;font-size:14px}}
                .stingvault-brand strong{{color:#ff8299;font-weight:760}}
                .stingvault-screen h1{{margin:7px 0 0;font-size:clamp(32px,7vw,47px);color:#fff2f6;line-height:1.1}}
                .stingvault-screen p{{margin:12px 0 0;color:#dbaab6}}
                .stingvault-progress{{visibility:hidden;width:144px;height:3px;margin:20px auto 0;overflow:hidden;
                    border-radius:8px;background:#512339}}
                .stingvault-progress span{{display:block;width:100%;height:100%;transform:scaleX(0);
                    transform-origin:left;background:#ff9ab7}}
                .stingvault-screen.is-opening .stingvault-lock::before{{animation:stingvault-release 920ms ease both}}
                .stingvault-screen.is-opening .stingvault-progress{{visibility:visible}}
                .stingvault-screen.is-opening .stingvault-progress span{{animation:stingvault-progress 920ms ease-out both}}
                @keyframes stingvault-release{{0%,62%{{transform:none}}100%{{transform:translateY(-9px) rotate(-18deg)}}}}
                @keyframes stingvault-progress{{from{{transform:scaleX(0)}}to{{transform:scaleX(1)}}}}
                .poller-gate main{{max-width:440px;margin:0;padding:0}}
                .poller-login{{margin:0;padding:clamp(16px,4vw,24px);border-radius:15px;border-color:#30445c;
                    background:#101b29;box-shadow:0 22px 54px #0007}}
                .poller-login .brand{{margin:0 0 12px;padding-bottom:12px;border-bottom:1px solid #27394b;
                    gap:10px;font-size:16px;letter-spacing:.01em}}
                .poller-login .mark{{width:42px;height:42px;border-radius:12px}}
                .poller-login h1{{font-size:clamp(22px,5.5vw,26px);line-height:1.2;letter-spacing:-.035em}}
                .poller-device{{margin:4px 0 14px;color:#a8bacb}}
                .poller-login-form{{display:grid;gap:10px;align-items:stretch;margin:0}}
                .poller-login-form label{{display:grid;gap:5px;font-weight:600}}
                .poller-login-form input[type=password],.poller-login-form button{{display:block;width:100%;
                    min-width:0;height:42px;margin:0;border-radius:7px;font-size:14px}}
                .poller-login-form input[type=password]{{padding:0 13px;background:#0b1522;border-color:#39536b}}
                .poller-login-form button{{background:#72e5cc;border-color:#72e5cc;color:#092422}}
                .poller-login .gateway-code-help{{margin-top:12px;color:#a8bacb}}
                .poller-login .gateway-code-help p{{margin:7px 0 0}}
                .poller-local{{display:flex;justify-content:space-between;gap:8px;margin-top:14px;padding-top:10px;
                    border-top:1px solid #2b3b4c;color:#9fb2c5;font-size:12px}}
                .poller-local span{{font-family:Consolas,monospace}}
                .poller-progress{{margin:0;padding:14px 16px;border-radius:9px;border:1px solid #39536b;color:#d5e6f3}}
                .timeline-addresses{{padding:14px 18px}}
                .alert-tabs{{display:flex;flex-wrap:wrap;gap:6px;margin:0 0 16px;border-bottom:1px solid var(--line);padding-bottom:8px}}
                .alert-tabs a[aria-current=page]{{box-shadow:none}}
                .rule-settings-panel{{padding:14px 18px}}
                .rule-settings-panel h2{{padding:0}}
                .rule-settings-panel>form{{display:block}}
                .rule-settings-heading{{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:14px}}
                .rule-settings-panel p{{margin:8px 0}}
                .rule-cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,270px),1fr));gap:14px}}
                .rule-card{{min-width:0;margin:0;padding:10px 16px 16px;border:1px solid var(--line);
                    border-radius:10px;background:var(--bg)}}
                .rule-card legend{{padding:0 7px;color:var(--text);font-weight:700}}
                .rule-card p{{margin:0 0 14px;color:var(--muted)}}
                .rule-fields{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,145px),1fr));gap:12px}}
                .rule-fields label{{display:grid;gap:5px;color:var(--muted);font-size:12px;font-weight:600}}
                .rule-fields input{{width:100%;min-width:0}}
                .rule-actions{{margin-top:14px}}
                .incident-picker{{margin:0 18px 14px}}
                .incident-review .incident-picker{{margin:12px 0}}
                .incident-evidence{{list-style:none;margin:12px 0;padding:0}}
                .incident-evidence>li{{display:grid;grid-template-columns:minmax(0,1fr) max-content;gap:12px;
                    align-items:center;padding:8px 0;border-bottom:1px solid var(--line)}}
                .incident-evidence-label{{display:grid;gap:3px;white-space:normal;overflow-wrap:anywhere}}
                .incident-evidence-label span{{color:var(--muted);font-variant-numeric:tabular-nums}}
                .incident-evidence>li>button{{white-space:nowrap;justify-self:end}}
                .incident-picker form{{display:grid;justify-items:start;margin:12px 0}}
                .incident-picker label:has(input[type=checkbox]){{display:flex;align-items:center;gap:8px;font-size:13px}}
                .incident-choices{{max-height:300px;overflow:auto;display:grid;gap:5px;padding:8px 12px;
                    border:1px solid var(--line);border-radius:8px;width:min(100%,750px)}}
                .device-comment-editor form{{margin:10px 0 0}}
                #page-tools>form,.rule-settings-panel>form,[data-panel="Trusted Devices"]>form{{margin:0 0 12px}}
                [data-panel="Trusted Devices"]>form{{padding:0 18px}}
                [data-panel="Trusted Devices"] td form,.alert-review{{margin:0}}
                #page-tools>form :is(button,input,select),.tool-form :is(button,input,select,.refresh),
                .rule-settings-panel :is(button,input,.refresh),[data-panel="Trusted Devices"] :is(button,input),
                .watch-actions button,.header-actions button{{min-height:38px}}
                #page-tools>form :is(button,input,select),.tool-form :is(button,input,select,.refresh),
                .rule-settings-panel form :is(button,input),[data-panel="Trusted Devices"] :is(button,input),
                .watch-actions button{{height:38px}}
                .tool-form .refresh,.rule-settings-panel .refresh,.overview-heading .refresh{{display:inline-flex;align-items:center}}
                .feed-status{{display:inline-flex;align-items:center;gap:7px;padding:4px 9px;border:1px solid currentColor;
                    border-radius:999px;font-weight:650;font-size:12px;line-height:1.25;white-space:nowrap}}
                .feed-status::before{{content:"";width:6px;height:6px;border-radius:50%;background:currentColor}}
                .feed-healthy{{color:#7ce9c7;background:#12332f}}
                .feed-gap{{color:#f3ca82;background:#372b20}}
                .feed-waiting{{color:#a9b9cc;background:#202d3e}}
                .overview-stats{{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:0 0 24px}}
                .overview-stat{{display:grid;gap:5px;padding:16px;background:var(--surface);border:1px solid var(--line);
                    border-radius:12px;color:var(--text);text-decoration:none}}
                .overview-stat:hover{{border-color:#46788a}}
                .overview-stat span{{font-weight:620}}
                .overview-stat strong{{font-size:clamp(24px,3vw,34px);line-height:1.15;font-variant-numeric:tabular-nums}}
                .overview-stat small,.overview-chart p,.overview-axis{{color:var(--muted);font-size:12px}}
                .overview-heading{{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:0 0 12px}}
                .overview-heading h2,.overview-chart h2{{padding:0}}
                .overview-charts{{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}}
                .overview-chart{{margin:0;min-width:0;padding:15px;--series:#64e0c0}}
                .chart-firewall{{--series:#edbb79}}.chart-alerts{{--series:#82aaff}}
                .overview-chart p{{margin:4px 0 0}}
                .overview-bars{{display:grid;grid-template-columns:repeat(24,minmax(0,1fr));gap:3px;height:120px;margin-top:14px;
                    border-bottom:1px solid #3a5069;background:repeating-linear-gradient(to top,transparent 0 24%,#233247 24% 25%)}}
                button.overview-bar{{display:flex;align-items:flex-end;min-width:0;padding:0;border:0;border-radius:2px 2px 0 0;
                    background:transparent;color:inherit}}
                button.overview-bar span{{width:100%;height:max(2px,var(--bar-height));border-radius:2px 2px 0 0;background:var(--series)}}
                button.overview-bar.no-sample span{{background:#3a5069}}
                button.overview-bar:hover,button.overview-bar:focus-visible{{background:#294359}}
                .overview-axis{{display:flex;justify-content:space-between;margin-top:6px;font-variant-numeric:tabular-nums}}
                .overview-chart .overview-point{{margin-top:10px;color:#c3d3e4}}
                @media(max-width:1080px){{.overview-charts{{grid-template-columns:repeat(2,minmax(0,1fr))}}}}
                @media(max-width:800px){{.overview-stats{{grid-template-columns:repeat(2,minmax(0,1fr))}}
                    .overview-charts{{grid-template-columns:minmax(0,1fr)}}}}
                textarea{{width:min(320px,100%);min-height:64px;resize:vertical;font:inherit;color:var(--text);
                    background:#111f31;border:1px solid #30465d;border-radius:7px;padding:8px}}
                .address-history-toolbar{{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin:14px 0 6px}}
                .alert-evidence .address-history-toolbar h3{{margin:0}}
                .address-history-toolbar input{{width:min(150px,100%);font-size:12px}}
                .actions{{display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end;padding:0 18px 16px;margin:0}}
                .filter-bar{{padding:14px;background:#101c2b;border:1px solid var(--line);border-radius:10px;margin-bottom:15px}}
                .capture-action{{display:flex;align-items:center;gap:12px;margin:0 0 15px}}.source-inline{{font-size:12px;color:var(--muted)}}
                .editor label{{min-width:120px}}.editor input[name=note]{{width:215px}}
                .row-actions{{display:flex;gap:10px;align-items:center}}.row-actions form{{margin:0}}
                .notice,.result{{padding:12px 18px;margin:0;color:var(--accent);border-top:1px solid var(--line);overflow-wrap:anywhere}}
                .result{{border:1px solid #286356;border-radius:8px;background:#102d31;margin:0 0 15px}}
                input,select,button,.refresh{{font:inherit;padding:8px 11px;border:1px solid #30465d;border-radius:7px;
                    background:#111f31;color:var(--text);text-decoration:none}}
                button{{background:#42d2bb;border-color:#42d2bb;color:#071e24;font-weight:700;cursor:pointer}}
                button.subtle,.header-actions button,.refresh{{background:#14263a;border-color:#30465d;color:var(--text);font-weight:500;cursor:pointer}}
                button:hover,.refresh:hover{{border-color:var(--accent);filter:brightness(1.08)}}
                :focus-visible{{outline:2px solid var(--accent);outline-offset:2px}}
                @media(max-width:1150px){{.metrics{{grid-template-columns:repeat(3,minmax(0,1fr))}}.analytics-grid{{grid-template-columns:1fr}}}}
                @media(max-width:840px){{.layout{{grid-template-columns:1fr}}aside{{position:static;height:auto;padding:14px 16px;
                  border-right:0;border-bottom:1px solid var(--line)}}.brand{{margin:0 0 12px}}.sidebar-foot{{display:none}}
                  nav{{display:flex;flex-wrap:wrap}}.metrics{{grid-template-columns:repeat(2,minmax(0,1fr))}}.source-grid{{grid-template-columns:1fr}}header{{align-items:flex-start;flex-direction:column}}}}
                </style><div class="layout{' poller-gate' if poll_state and poll_state != 'running' else ''}{' stingvault-locked' if sealed_state == 'locked' else ''}"><aside>
                {BRAND}
                <p class="creator-credit">Created by <a href="https://github.com/Jerryisnotsus" target="_blank" rel="noopener noreferrer">Jerryisnotsus</a></p>
                <nav aria-label="Dashboard">{nav}</nav>{pull_status}{settings_nav}<div class="sidebar-foot"><strong>LOCAL CONSOLE</strong>127.0.0.1:{self.server.server_port}<br>AT&amp;T BGW320</div></aside>
                <main><header><div><h1>{title}</h1><p class="subtitle">{description}</p></div><div class="header-actions">
                <span class="refresh-status" id="refresh-status" role="status">Auto-refresh · {refresh_ms // 1000}s</span>
                <button type="button" id="pause-button" aria-pressed="false">Pause</button><button type="button" id="refresh-button">Refresh</button></div></header>
                <div id="page-tools">{ip_filter}{controls}</div><div id="snapshot">{snapshot}</div></main></div>
                <div id="request-busy" class="request-busy" role="status" hidden></div>
                <script nonce="{nonce}">
                let refreshing = false, paused = false, actionPending = false, actionVersion = 0;
                const requestBusy = document.getElementById('request-busy');
                let lockedButtons = null;
                function startRequest(message) {{
                    if (lockedButtons) return false;
                    lockedButtons = [...document.querySelectorAll('button:not(:disabled)')];
                    lockedButtons.forEach(button => {{ button.disabled = true; }});
                    const modal = document.querySelector('dialog:modal');
                    (modal || document.body).prepend(requestBusy);
                    requestBusy.textContent = message;
                    requestBusy.hidden = false;
                    return true;
                }}
                function endRequest() {{
                    lockedButtons?.forEach(button => {{ button.disabled = false; }});
                    lockedButtons = null;
                    requestBusy.hidden = true;
                    if (requestBusy.parentElement !== document.body) document.body.append(requestBusy);
                }}
                window.addEventListener('pageshow', endRequest);
                const sealedState = {json.dumps(sealed_state)};
                const reduceMotion = matchMedia('(prefers-reduced-motion: reduce)');
                async function revealVaultDashboard() {{
                    if (!vaultArrival) return;
                    const layout = document.querySelector('.layout');
                    const mark = layout.querySelector('.brand .mark');
                    const travel = document.createElement('div');
                    try {{
                        const target = mark.getBoundingClientRect();
                        const {{x, y, width, height}} = vaultArrival;
                        const scorpion = new Image();
                        scorpion.src = '/stingvault.png';
                        scorpion.alt = '';
                        const shield = mark.cloneNode(true);
                        travel.className = 'vault-travel-mark';
                        travel.setAttribute('aria-hidden', 'true');
                        Object.assign(travel.style, {{left: `${{target.x}}px`, top: `${{target.y}}px`,
                            width: `${{target.width}}px`, height: `${{target.height}}px`}});
                        travel.append(scorpion, shield);
                        document.body.append(travel);
                        const slide = travel.animate([
                            {{transform: `translate(${{x - target.x}}px, ${{y - target.y}}px) scale(${{width / target.width}}, ${{height / target.height}})`}},
                            {{transform: 'none'}}
                        ], {{duration:1120, easing:'cubic-bezier(.48,.08,.22,1)', fill:'both'}});
                        scorpion.animate([{{opacity:1}}, {{opacity:0}}], {{delay:150, duration:690, fill:'both'}});
                        shield.animate([{{opacity:0}}, {{opacity:1}}], {{delay:230, duration:690, fill:'both'}});
                        await slide.finished;
                        if (await vaultState().catch(() => 'locked') !== 'unlocked') {{
                            layout.style.visibility = 'hidden';
                            location.replace(location.pathname);
                            return;
                        }}
                        await layout.animate([{{opacity:0}}, {{opacity:1}}],
                            {{duration:620, easing:'ease-out'}}).finished;
                    }} finally {{
                        document.documentElement.classList.remove('vault-arriving');
                        travel.remove();
                    }}
                }}
                let checkingKey = false;
                async function vaultState() {{
                    const response = await fetch('/history-lock-state', {{cache:'no-store'}});
                    return response.ok ? (await response.json()).state : 'locked';
                }}
                async function showUnlockSequence() {{
                    const screen = document.querySelector('.stingvault-screen');
                    if (!screen || reduceMotion.matches) return;
                    const title = screen.querySelector('h1');
                    const status = screen.querySelector('.stingvault-status');
                    const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
                    screen.classList.add('is-opening');
                    title.textContent = 'Access restored';
                    status.textContent = 'Key recognized.';
                    await pause(350);
                    status.textContent = 'Vault verified.';
                    await pause(350);
                    status.textContent = 'Opening dashboard…';
                    await pause(220);
                    screen.closest('.layout').classList.add('is-leaving');
                    await pause(760);
                    return screen.querySelector('.stingvault-lock-body img').getBoundingClientRect();
                }}
                function resetUnlockSequence() {{
                    const screen = document.querySelector('.stingvault-screen.is-opening');
                    if (!screen) return;
                    screen.closest('.layout').classList.remove('is-leaving');
                    screen.classList.remove('is-opening');
                    screen.querySelector('h1').textContent = 'History locked';
                    screen.querySelector('.stingvault-status').textContent = 'Saved history is currently unavailable.';
                }}
                async function checkVault() {{
                    if (checkingKey || document.documentElement.classList.contains('vault-arriving')) return;
                    checkingKey = true;
                    try {{
                        const state = await vaultState();
                        if (state === sealedState) return;
                        if (sealedState === 'locked') {{
                            const origin = await showUnlockSequence();
                            if (await vaultState() !== 'unlocked') {{
                                resetUnlockSequence();
                                return;
                            }}
                            if (origin) {{
                                const {{x, y, width, height}} = origin;
                                try {{
                                    sessionStorage.setItem('stingvault-arrival', JSON.stringify(
                                        {{x, y, width, height, path:location.pathname, time:Date.now()}}));
                                }} catch {{}}
                            }}
                        }}
                        location.replace(location.pathname);
                    }} catch {{
                        if (sealedState === 'unlocked') location.replace(location.pathname);
                        else resetUnlockSequence();
                    }} finally {{
                        checkingKey = false;
                    }}
                }}
                if (sealedState) {{
                    setInterval(checkVault, 1000);
                    window.addEventListener('pageshow', checkVault);
                }}
                const pollState = {json.dumps(poll_state)};
                if (pollState && sealedState !== 'locked') {{
                    setInterval(async () => {{
                        try {{
                            const response = await fetch('/history-poll-state', {{cache:'no-store'}});
                            if (response.ok && (await response.json()).state !== pollState) location.replace('/');
                        }} catch {{}}
                    }}, pollState === 'running' ? 5000 : 1000);
                }}
                function animateSurface(node) {{
                    if (!node?.animate || reduceMotion.matches) return;
                    node.animate([{{opacity:0.82,transform:'translateY(5px)'}}, {{opacity:1,transform:'translateY(0)'}}],
                        {{duration:145,easing:'cubic-bezier(.2,.75,.3,1)'}});
                }}
                if (!vaultArrival && sealedState !== 'locked') animateSurface(document.querySelector('main'));
                document.addEventListener('toggle', event => {{
                    if (event.target.matches('.tool-disclosure[open]'))
                        animateSurface(event.target.querySelector('.tool-form'));
                }}, true);
                const organizations = new Map(), organizationsPending = new Set();
                async function updateOrganizationLabels() {{
                    const nodes = () => [...document.querySelectorAll('[data-organization-ip]')];
                    const paint = () => {{
                        for (const node of nodes()) {{
                            const organization = organizations.get(node.dataset.organizationIp);
                            if (!organization) continue;
                            node.textContent = organization.organization + ' · AS' + organization.asn;
                            node.hidden = false;
                        }}
                    }};
                    const missing = [...new Set(nodes().map(node => node.dataset.organizationIp))]
                        .filter(ip => !organizations.has(ip) && !organizationsPending.has(ip));
                    paint();
                    for (let start = 0; start < missing.length; start += 100) {{
                        const batch = missing.slice(start, start + 100);
                        const params = new URLSearchParams();
                        for (const ip of batch) {{
                            params.append('ip', ip);
                            organizationsPending.add(ip);
                        }}
                        try {{
                            const response = await fetch('/ip-organizations?' + params);
                            if (!response.ok) return;
                            const results = await response.json();
                            for (const ip of batch) organizations.set(ip, results[ip] || null);
                            paint();
                        }} catch (error) {{
                            return; // Keep the numeric addresses visible if enrichment is unavailable.
                        }} finally {{
                            for (const ip of batch) organizationsPending.delete(ip);
                        }}
                    }}
                }}
                const dnsResults = new Map();
                function paintReverseDns(ip, hostname) {{
                    for (const block of document.querySelectorAll('[data-reverse-dns]')) {{
                        if (block.dataset.reverseDns !== ip) continue;
                        block.querySelector('button').hidden = true;
                        block.querySelector('output').textContent = hostname
                            ? 'Reverse DNS Hostname: ' + hostname : 'No reverse DNS hostname found.';
                    }}
                }}
                function addFieldPlaceholders(root) {{
                    const hints = {{
                        ip: 'e.g. 192.168.1.10',
                        mac: 'e.g. 02:00:00:00:00:08',
                        port: 'e.g. 443',
                        protocol: 'e.g. TCP or UDP',
                        reason: 'e.g. Policy',
                        watch: 'IP or MAC address',
                        target: 'IP or MAC address',
                        comment: 'e.g. Dad’s laptop',
                        notes: 'Findings or follow-up',
                        title: 'e.g. Unusual evening traffic',
                        access_code: 'Code from your gateway',
                        baseline_days: '3–28 days',
                        spike_factor: 'e.g. 3',
                        spike_min: 'e.g. 50 connections',
                        cooldown_minutes: 'Minutes (0 for none)',
                        incident_threshold: 'e.g. 3 alerts',
                        incident_window_minutes: 'e.g. 30 minutes',
                        hostname: 'e.g. example.com',
                        source_ip: 'e.g. 192.168.1.10',
                        neighbor_ip: 'e.g. 192.168.1.50',
                        interface_index: 'e.g. 12',
                        note: 'Reason for this entry',
                        key: 'Hostname, IP, or MAC',
                        value: 'Expected value or label',
                    }};
                    const selector = 'textarea,input:not([type=hidden],[type=checkbox],[type=radio],[type=submit],[type=button])';
                    for (const field of root.querySelectorAll(selector)) {{
                        if (field.disabled || field.readOnly) continue;
                        if (field.type === 'datetime-local') {{
                            field.setAttribute('aria-description', 'Choose a date and time in your local time.');
                            continue;
                        }}
                        let message = field.getAttribute('placeholder') || hints[field.name];
                        if (field.name === 'page') message = `${{field.min}}–${{field.max}}`;
                        if (field.name === 'target' && field.form?.getAttribute('action') === '/manage') {{
                            message = 'IP address or hostname';
                        }}
                        if (!message) continue;
                        field.setAttribute('placeholder', message);
                    }}
                }}
                function enhanceDashboard() {{
                    addFieldPlaceholders(document);
                    const selectors = 'td.wrap-cell,td.col-src_ip,td.col-dst_ip,td.col-source_ip,td.col-destination_ip,' +
                        'td.col-ip,td.col-mac,td.col-src_mac,td.col-dst_mac,dl dd,.address-list li > span,[data-history-ip] > strong';
                    for (const field of document.querySelectorAll(selectors)) {{
                        if (field.dataset.hasAddressCopy) continue;
                        const value = [...field.childNodes].filter(node => node.nodeType === Node.TEXT_NODE)
                            .map(node => node.textContent).join('').trim().replace(/ \\(Last known\\)$/i, '');
                        const mac = /^(?:[a-f0-9]{{2}}[:-]){{5}}[a-f0-9]{{2}}$/i.test(value);
                        const ipv4 = /^\\d{{1,3}}(?:\\.\\d{{1,3}}){{3}}$/.test(value)
                            && value.split('.').every(part => Number(part) <= 255);
                        let ipv6 = false;
                        if (!mac && value.includes(':') && /^[a-f0-9:.]+$/i.test(value)) {{
                            try {{ ipv6 = Boolean(new URL('http://[' + value + ']')); }} catch {{}}
                        }}
                        if (!mac && !ipv4 && !ipv6) continue;
                        const button = document.createElement('button');
                        button.type = 'button';
                        button.className = 'copy-address';
                        button.dataset.copyAddress = value;
                        button.title = mac ? 'Copy MAC address' : 'Copy IP address';
                        button.setAttribute('aria-label', button.title + ' ' + value);
                        field.dataset.hasAddressCopy = 'true';
                        field.insertBefore(button, field.querySelector(':scope > .ip-organization'));
                    }}
                    const dnsMarkers = '[data-panel="Observed Connections"] [data-organization-ip], ' +
                        '#connection-preview .evidence-details [data-organization-ip]';
                    for (const marker of document.querySelectorAll(dnsMarkers)) {{
                        const ip = marker.dataset.organizationIp;
                        if (marker.nextElementSibling?.dataset.reverseDns === ip) continue;
                        const block = document.createElement('span');
                        block.className = 'reverse-dns';
                        block.dataset.reverseDns = ip;
                        const button = document.createElement('button');
                        button.type = 'button';
                        button.className = 'reverse-dns-button';
                        button.textContent = 'Look up DNS';
                        button.setAttribute('aria-label', 'Look up reverse DNS for ' + ip);
                        block.append(button, document.createElement('output'));
                        marker.after(block);
                        if (dnsResults.has(ip)) paintReverseDns(ip, dnsResults.get(ip));
                    }}
                    updateOrganizationLabels();
                }}
                revealVaultDashboard().catch(() => {{}}).then(enhanceDashboard);
                function scrollToSection(id) {{
                    document.getElementById(id)?.scrollIntoView({{
                        behavior: reduceMotion.matches ? 'auto' : 'smooth',
                        block: 'start'
                    }});
                }}
                const feedbackUrl = new URL(location.href);
                for (const key of ['action_result', 'watch_result', 'result']) {{
                    if (feedbackUrl.searchParams.has(key)) feedbackUrl.searchParams.delete(key);
                }}
                if (feedbackUrl.href !== location.href) history.replaceState(history.state, '', feedbackUrl);
                function showActionToast(message) {{
                    document.querySelector('.action-toast')?.remove();
                    const toast = document.createElement('p');
                    toast.className = 'action-toast';
                    toast.setAttribute('role', 'status');
                    toast.textContent = message;
                    document.body.append(toast);
                }}
                document.addEventListener('click', async event => {{
                    const dnsButton = event.target.closest('button.reverse-dns-button');
                    if (dnsButton) {{
                        const ip = dnsButton.parentElement.dataset.reverseDns;
                        dnsButton.disabled = true;
                        dnsButton.textContent = 'Looking up…';
                        try {{
                            const response = await fetch('/reverse-dns', {{
                                method:'POST', body:new URLSearchParams({{ip,token:{json.dumps(csrf_token)}}}),
                                signal:AbortSignal.timeout(20000)
                            }});
                            const result = await response.json();
                            if (!response.ok) throw new Error(result.message || 'Reverse DNS is unavailable.');
                            dnsResults.set(ip, result.hostname);
                            paintReverseDns(ip, result.hostname);
                        }} catch (error) {{
                            showActionToast(error.name === 'TimeoutError' ? 'DNS lookup timed out. Try again shortly.' : error.message);
                        }} finally {{
                            dnsButton.disabled = false;
                            dnsButton.textContent = 'Look up DNS';
                        }}
                        return;
                    }}
                    const button = event.target.closest('button[data-copy-address]');
                    if (!button) return;
                    const address = button.dataset.copyAddress;
                    try {{
                        await navigator.clipboard.writeText(address);
                    }} catch {{
                        const field = document.createElement('textarea');
                        field.value = address;
                        field.readOnly = true;
                        field.style.cssText = 'position:fixed;left:-9999px;top:0';
                        (button.closest('dialog[open]') || document.body).append(field);
                        field.select();
                        let copied = false;
                        try {{ copied = document.execCommand('copy'); }} catch {{}}
                        field.remove();
                        button.focus({{preventScroll:true}});
                        if (!copied) {{
                            showActionToast('Could not copy. Select the address and press Ctrl+C.');
                            return;
                        }}
                    }}
                    showActionToast('Address copied.');
                }});
                async function updateDashboard(kind, url, data) {{
                    if (actionPending || !startRequest(data ? 'Saving changes…' : 'Loading results…')) return;
                    actionPending = true;
                    actionVersion++;
                    let message = '';
                    try {{
                        if (data) {{
                            const result = await fetch(url, {{method:'POST', body:data, headers:{{Accept:'application/json'}}}});
                            if (!result.ok) throw new Error('Action could not be completed.');
                            message = (await result.json()).message;
                            url = new URL(location.href);
                        }}
                        const response = await fetch(url, {{cache:'no-store', headers:{{Accept:'application/json'}}}});
                        if (!response.ok) {{
                            if (response.status === 400 && response.headers.get('Content-Type')?.includes('application/json')) {{
                                throw new Error((await response.json()).message);
                            }}
                            throw new Error('Could not load the updated results.');
                        }}
                        const incoming = new DOMParser().parseFromString(await response.text(), 'text/html');
                        let id = 'snapshot';
                        if (kind === 'watch') id = 'watchlist';
                        if (kind === 'history' || kind === 'verdict' ||
                            (kind === 'page' && document.getElementById('alert-results'))) id = 'alert-results';
                        const current = document.getElementById(id);
                        const next = incoming.getElementById(id);
                        if (!current || !next) throw new Error('Could not load the updated results.');
                        const viewport = [scrollX, scrollY];
                        const oldScroll = current.querySelector('.scroll');
                        const tableScroll = [oldScroll?.scrollLeft || 0, oldScroll?.scrollTop || 0];
                        const newScroll = next.querySelector('.scroll');
                        if (kind === 'history') document.querySelector('dialog[open]')?.close();
                        if (kind === 'watch' && data) document.getElementById('watch-confirmation')?.close();
                        if (id === 'snapshot') current.replaceChildren(...next.children);
                        else current.replaceWith(next);
                        if (newScroll) newScroll.scrollTo(tableScroll[0], kind === 'page' ? 0 : tableScroll[1]);
                        if (kind === 'history' || kind === 'filter') {{
                            const notice = incoming.querySelector('.action-toast');
                            if (notice) {{
                                message = notice.textContent;
                                notice.remove();
                            }}
                            document.getElementById('page-tools').replaceChildren(...incoming.getElementById('page-tools').children);
                        }} else if (kind === 'watch' && !data) {{
                            const filters = document.querySelector('#detection-history form');
                            filters?.querySelector('[name=watch]')?.remove();
                            if (filters && url.searchParams.get('watch')) {{
                                const input = document.createElement('input');
                                input.type = 'hidden';
                                input.name = 'watch';
                                input.value = url.searchParams.get('watch');
                                filters.append(input);
                            }}
                        }}
                        if (!data && url.href !== location.href) history.pushState({{siem: true}}, '', url);
                        if (message) showActionToast(message);
                        window.scrollTo(...viewport);
                        if (kind === 'history') scrollToSection('detection-history');
                        if (kind === 'page') document.getElementById('result-pages')?.scrollIntoView({{block:'start'}});
                        enhanceDashboard();
                        animateSurface(document.getElementById(id));
                    }} catch (error) {{
                        if (kind === 'watch' && data) document.getElementById('watch-confirmation')?.close();
                        showActionToast(message ? message + ' Refresh the dashboard for the latest results.' :
                            error.message || 'Action could not be completed.');
                    }} finally {{
                        actionPending = false;
                        endRequest();
                    }}
                }}
                document.addEventListener('click', event => {{
                    if (event.target.closest('#watchlist-jump')) {{
                        scrollToSection('watchlist');
                        return;
                    }}
                    const previewLink = event.target.closest('a[data-connection-preview]');
                    if (previewLink && event.button === 0 && !event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey) {{
                        event.preventDefault();
                        loadPreview(previewLink.href, 'connection-preview', previewLink);
                        return;
                    }}
                    const link = event.target.closest('a[data-update]');
                    if (!link || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey
                        || link.pathname !== location.pathname && !(link.pathname === '/history-alerts' && location.pathname === '/')) return;
                    event.preventDefault();
                    const url = new URL(link.href);
                    if (link.dataset.update === 'history') {{
                        const watch = new URLSearchParams(location.search).get('watch');
                        if (watch) url.searchParams.set('watch', watch);
                    }}
                    updateDashboard(link.dataset.update, url);
                }});
                async function loadPreview(url, id, trigger) {{
                    if (actionPending || !startRequest('Loading preview…')) return;
                    actionPending = true;
                    actionVersion++;
                    try {{
                        const response = await fetch(url, {{cache:'no-store'}});
                        const incoming = new DOMParser().parseFromString(await response.text(), 'text/html');
                        const dialog = incoming.getElementById(id);
                        if (!response.ok || !dialog) {{
                            const detail = [...incoming.querySelectorAll('p')].find(p => p.textContent.startsWith('Message: '));
                            throw new Error(detail ? detail.textContent.slice(9) : 'Could not load the preview.');
                        }}
                        dialog.removeAttribute('open');
                        document.getElementById('snapshot').append(dialog);
                        addFieldPlaceholders(dialog);
                        dialog.addEventListener('close', () => dialog.remove(), {{once:true}});
                        endRequest();
                        trigger?.focus({{preventScroll:true}});
                        dialog.showModal();
                        enhanceDashboard();
                        animateSurface(dialog);
                    }} catch (error) {{
                        showActionToast(error.message);
                    }} finally {{
                        actionPending = false;
                        endRequest();
                    }}
                }}
                document.addEventListener('submit', event => {{
                    const form = event.target;
                    if (form.hasAttribute('data-watch-preview')) {{
                        event.preventDefault();
                        const url = new URL(form.getAttribute('action'), location.href);
                        url.search = new URLSearchParams(new FormData(form, event.submitter));
                        loadPreview(url, 'watch-confirmation', event.submitter);
                        return;
                    }}
                    if (!form.dataset.update) {{
                        if (form.method.toLowerCase() !== 'post') return;
                        const path = new URL(form.action).pathname;
                        if (!startRequest(path === '/history-poller' ? 'Starting gateway polling…' : 'Working…')) {{
                            event.preventDefault();
                            return;
                        }}
                        form.querySelector('[data-submit-copy]')?.remove();
                        if (event.submitter?.name) {{
                            const copy = document.createElement('input');
                            copy.type = 'hidden';
                            copy.name = event.submitter.name;
                            copy.value = event.submitter.value;
                            copy.dataset.submitCopy = '';
                            form.append(copy);
                        }}
                        return;
                    }}
                    event.preventDefault();
                    const fields = new URLSearchParams(new FormData(form, event.submitter));
                    const url = new URL(form.getAttribute('action') || location.href, location.href);
                    const post = form.method.toLowerCase() === 'post';
                    if (!post) url.search = fields;
                    updateDashboard(form.dataset.update, url, post ? fields : null);
                }});
                window.addEventListener('popstate', () => location.reload());
                function updatePullAges() {{
                    for (const clock of document.querySelectorAll('#gateway-pulls time[data-pull-age]')) {{
                        const seconds = Math.max(0, Math.floor((Date.now() - Date.parse(clock.dateTime)) / 1000));
                        const [amount, unit] = seconds >= 3600 ? [Math.floor(seconds / 3600), 'hour']
                            : seconds >= 60 ? [Math.floor(seconds / 60), 'minute'] : [seconds, 'second'];
                        clock.textContent = 'last ' + amount + ' ' + unit + (amount === 1 ? '' : 's') + ' ago';
                    }}
                }}
                if (document.getElementById('gateway-pulls')) {{
                    updatePullAges();
                    setInterval(updatePullAges, 1000);
                }}
                document.getElementById('snapshot').addEventListener('click', event => {{
                    const point = event.target.closest('button[data-chart-point]');
                    if (point) point.closest('.overview-chart').querySelector('.overview-point').textContent = point.dataset.chartPoint;
                    const trigger = event.target.closest('button[data-dialog]');
                    if (trigger) {{
                        trigger.focus({{preventScroll:true}});
                        const dialog = document.getElementById(trigger.dataset.dialog);
                        dialog.showModal();
                        animateSurface(dialog);
                    }}
                }});
                document.getElementById('snapshot').addEventListener('input', event => {{
                    if (!event.target.matches('[data-address-search]')) return;
                    const history = event.target.closest('[data-address-history]');
                    const query = event.target.value.trim().toLowerCase();
                    let any = false;
                    for (const row of history.querySelectorAll('[data-history-ip]')) {{
                        row.hidden = !row.dataset.historyIp.toLowerCase().includes(query);
                        if (!row.hidden) any = true;
                    }}
                    history.querySelector('[data-address-empty]').hidden = any;
                }});
                document.getElementById('snapshot').addEventListener('change', event => {{
                    const picker = event.target.closest('.incident-picker');
                    if (!picker) return;
                    const all = picker.querySelector('[data-select-incident-alerts]');
                    const choices = [...picker.querySelectorAll('input[name=alert_ids]')];
                    if (event.target === all) choices.forEach(choice => {{ choice.checked = all.checked; }});
                    const count = choices.filter(choice => choice.checked).length;
                    all.checked = count === choices.length;
                    all.indeterminate = count > 0 && count < choices.length;
                }});
                async function refresh(showNotice = false) {{
                    if (sealedState === 'locked' || refreshing || actionPending || lockedButtons) return;
                    if (document.querySelector('.incident-picker[open], .incident-review:focus-within, dialog:modal:has(.device-comment-editor), .device-comment-editor:focus-within')) return;
                    if (showNotice) startRequest('Refreshing dashboard…');
                    refreshing = true;
                    const version = actionVersion;
                    const status = document.getElementById('refresh-status');
                    try {{
                        const response = await fetch(location.href, {{cache:'no-store'}});
                        if (!response.ok) throw new Error('Refresh failed');
                        const incoming = new DOMParser().parseFromString(await response.text(), 'text/html');
                        if (version !== actionVersion) return;
                        const snapshot = document.getElementById('snapshot');
                        const next = incoming.getElementById('snapshot');
                        if (!next) throw new Error('Dashboard unavailable');
                        const viewport = [window.scrollX, window.scrollY];
                        const pulls = document.getElementById('gateway-pulls');
                        const nextPulls = incoming.getElementById('gateway-pulls');
                        if (pulls && nextPulls) {{
                            pulls.replaceWith(nextPulls);
                            updatePullAges();
                        }}
                        const selection = window.getSelection();
                        if (snapshot.contains(document.activeElement) || (selection && !selection.isCollapsed &&
                            (snapshot.contains(selection.anchorNode) || snapshot.contains(selection.focusNode)))) {{
                            window.scrollTo(...viewport);
                            return;
                        }}
                        const session = document.getElementById('gateway-session');
                        const nextSession = incoming.getElementById('gateway-session');
                        if (session && nextSession && !session.contains(document.activeElement) && session.textContent !== nextSession.textContent) {{
                            session.replaceWith(nextSession);
                        }}
                        const expanded = new Map(Array.from(snapshot.querySelectorAll('details[open]'),
                            detail => [detail.dataset.key, detail]));
                        const positions = new Map(Array.from(snapshot.querySelectorAll('section[data-panel]'), panel => {{
                            const scroll = panel.querySelector('.scroll');
                            return [panel.dataset.panel, [scroll.scrollTop, scroll.scrollLeft]];
                        }}));
                        for (const detail of next.querySelectorAll('details')) {{
                            if (expanded.has(detail.dataset.key)) {{
                                detail.open = true;
                                expanded.delete(detail.dataset.key);
                            }}
                        }}
                        // Keep an open packet available even after it falls outside the newest rows.
                        for (const detail of expanded.values()) {{
                            const cell = detail.closest('td.col-details');
                            if (!cell) continue;
                            const panelName = cell.closest('section').dataset.panel;
                            const panel = Array.from(next.querySelectorAll('section[data-panel]')).find(p => p.dataset.panel === panelName);
                            if (panel) {{
                                panel.querySelector('tbody').append(detail.closest('tr').cloneNode(true));
                            }}
                        }}
                        snapshot.replaceChildren(...next.children);
                        enhanceDashboard();
                        for (const panel of snapshot.querySelectorAll('section[data-panel]')) {{
                            const [top, left] = positions.get(panel.dataset.panel) || [0, 0];
                            panel.querySelector('.scroll').scrollTo(left, top);
                        }}
                        status.textContent = 'Updated ' + new Date().toLocaleTimeString();
                        if (showNotice) showActionToast('Dashboard refreshed.');
                        window.scrollTo(...viewport);
                    }} catch (error) {{
                        status.textContent = 'Refresh failed · showing last data';
                        if (showNotice) showActionToast('Refresh failed. Showing the last available data.');
                    }} finally {{
                        refreshing = false;
                        if (showNotice) endRequest();
                    }}
                }}
                document.getElementById('refresh-button').addEventListener('click', () => refresh(true));
                document.getElementById('pause-button').addEventListener('click', event => {{
                    paused = !paused;
                    event.currentTarget.textContent = paused ? 'Resume' : 'Pause';
                    event.currentTarget.setAttribute('aria-pressed', String(paused));
                    document.getElementById('refresh-status').textContent = paused ? 'Auto-refresh paused' : 'Auto-refresh · {refresh_ms // 1000}s';
                    showActionToast(paused ? 'Auto-refresh paused.' : 'Auto-refresh resumed.');
                    if (!paused) refresh();
                }});
                setInterval(() => {{
                    if (!paused && (document.getElementById('gateway-pulls') ||
                        !document.getElementById('snapshot').contains(document.activeElement))) refresh();
                }}, {refresh_ms});
                </script></html>""".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "same-origin")
            self.send_header("Content-Security-Policy",
                             f"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; "
                             "img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.write_body(body)

    class LocalDashboardServer(HTTPServer):
        allow_reuse_address = os.name != "nt"

        def server_bind(self):
            if os.name == "nt":
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            super().server_bind()

    server = LocalDashboardServer(("127.0.0.1", port), Handler)
    server.gateway_admin_controller = gateway_admin_controller
    return server


def dashboard(port=8765, sealed=None, poller=None, open_browser=False, desktop=False, setup=None):
    re550 = None
    if desktop:
        if os.name == "nt":
            from ctypes import c_wchar_p, windll
            from siem_windows_taskbar import APP_ID, attach_taskbar

            # Give the WebView its own Windows taskbar identity.
            windll.shell32.SetCurrentProcessExplicitAppUserModelID(c_wchar_p(APP_ID))
        try:
            import webview
        except ImportError:
            raise SystemExit("Desktop mode requires pywebview. Browser mode is available with --open.") from None
        if setup is not None or sealed is not None:
            from siem_re550 import Collector
            if setup is not None:
                setup.re550_factory = lambda vault: Collector(vault, webview)
            else:
                re550 = Collector(sealed.vault, webview)
    stop = threading.Event()
    try:
        server = dashboard_server(port, dashboard_admin=False, sealed=sealed, poller=poller, re550=re550, setup=setup)
    except OSError as error:
        if error.errno in (errno.EADDRINUSE, errno.EACCES, 10013, 10048):
            raise SystemExit(f"The dashboard could not open port {port}. Stop the existing dashboard or choose a different port.") from None
        raise
    with server:
        worker = None
        if sealed is not None:
            worker = threading.Thread(target=sealed.monitor, args=(stop,), daemon=True)
            worker.start()
        url = f"http://127.0.0.1:{server.server_port}"
        print(f"Dashboard: {url}", flush=True)
        try:
            if desktop:
                webview.settings["ALLOW_DOWNLOADS"] = True
                http_worker = threading.Thread(target=server.serve_forever, daemon=True)
                http_worker.start()
                try:
                    main_window = webview.create_window("Home SIEM", url, width=1260, height=850, min_size=(640, 460), text_select=True)
                    if os.name == "nt":
                        attach_taskbar(main_window, ROOT / "Start Home SIEM.lnk", BRAND_ICON)
                    if setup is not None:
                        main_window.events.closed += setup.close_re550
                    elif re550 is not None:
                        main_window.events.closed += re550.close
                    webview.start(gui="edgechromium", private_mode=True, icon=str(BRAND_ICON) if BRAND_ICON.is_file() else None)
                finally:
                    server.shutdown()
                    http_worker.join()
            elif open_browser:
                import webbrowser
                webbrowser.open(url)
                server.serve_forever()
            else:
                server.serve_forever()
        finally:
            if poller is not None:
                poller.close()
            if worker is not None:
                stop.set()
                worker.join()
                sealed.close()
            if server.gateway_admin_controller is not None:
                server.gateway_admin_controller.disconnect()


def gateway_capture_interface(gateway):
    if os.name != "nt":
        raise SystemExit("Specify a capture interface: python home_siem.py run <interface>")
    try:
        address = ipaddress.ip_address(gateway)
        guid = powershell_json(
            "$ErrorActionPreference='Stop'; "
            f"$route = Find-NetRoute -RemoteIPAddress '{address}' | "
            "Where-Object { $_.DestinationPrefix } | Select-Object -First 1; "
            "$adapter = Get-NetAdapter -InterfaceIndex $route.InterfaceIndex; "
            "ConvertTo-Json -InputObject (([guid]$adapter.InterfaceGuid).ToString('B')) -Compress"
        )
        if not isinstance(guid, str) or not re.fullmatch(r"\{[0-9a-fA-F-]{36}\}", guid):
            raise ValueError("No capture adapter found")
        return r"\Device\NPF_" + guid.upper()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise SystemExit(f"Could not select the gateway adapter: {error}. Run interfaces, then run <interface>.")


def run_all(args):
    no_capture = getattr(args, "no_capture", False)
    if not no_capture and args.interface is None:
        args.interface = gateway_capture_interface(args.gateway)

    try:
        server = dashboard_server(args.port, args.gateway, dashboard_admin=not (args.nat or args.gateway_admin))
    except OSError as error:
        raise SystemExit(f"Could not start dashboard on 127.0.0.1:{args.port}: {error}. Stop any existing dashboard first.")

    with server:
        requires_auth = args.nat or args.gateway_admin
        password = getpass("AT&T Device Access Code: ") if requires_auth else None
        web_thread = threading.Thread(target=server.serve_forever, name="Dashboard", daemon=True)
        loop = asyncio.new_event_loop()
        auth_ready = threading.Event()
        auth_verified = threading.Event()
        startup_errors = []

        def mark_verified():
            auth_verified.set()
            auth_ready.set()

        poll_task = loop.create_task(poll(args, password, mark_verified if requires_auth else None))

        def polling_worker():
            try:
                loop.run_until_complete(poll_task)
            except asyncio.CancelledError:
                pass
            except GatewayAccessError as error:
                startup_errors.append(str(error))
            except Exception as error:
                print(f"Polling stopped: {type(error).__name__}: {error}", flush=True)
                if requires_auth and not auth_ready.is_set():
                    startup_errors.append(f"Gateway authentication could not complete ({type(error).__name__}).")
            finally:
                auth_ready.set()
                loop.run_until_complete(loop.shutdown_asyncgens())
                loop.run_until_complete(loop.shutdown_default_executor())
                loop.close()

        poll_thread = threading.Thread(target=polling_worker, name="Gateway polling", daemon=True)
        poll_thread.start()
        web_started = False
        try:
            if requires_auth:
                while not auth_ready.wait(0.25):
                    pass
                if startup_errors:
                    raise GatewayAccessError(startup_errors[0])
                if not auth_verified.is_set():
                    raise GatewayAccessError("Gateway authentication ended without a verified protected page.")
            web_thread.start()
            web_started = True
            print(f"Home SIEM · dashboard: http://127.0.0.1:{args.port}", flush=True)
            if no_capture:
                print("Gateway polling is starting. Connect gateway management in Gateway flows for router connection samples.", flush=True)
                while web_thread.is_alive():
                    web_thread.join(0.5)
            else:
                print("Gateway polling, packet capture and visible DNS collection are starting.", flush=True)
                capture(args)
        finally:
            try:
                loop.call_soon_threadsafe(poll_task.cancel)
            except RuntimeError:
                # The polling worker may already have closed its loop.
                pass
            if web_started:
                server.shutdown()
                web_thread.join()
            if server.gateway_admin_controller is not None:
                server.gateway_admin_controller.disconnect()
            poll_thread.join()
            if web_started:
                print("Home SIEM stopped.", flush=True)


def reopen_existing_dashboard(port, desktop):
    """Open the current dashboard only after confirming it is Home SIEM."""
    from http.client import HTTPConnection, HTTPException

    if not 0 < port <= 65535:
        return False
    try:
        icon = BRAND_ICON.read_bytes()
    except OSError:
        return False
    for attempt in range(4):
        try:
            with closing(HTTPConnection("127.0.0.1", port, timeout=1)) as client:
                client.request("GET", "/home-siem.ico")
                response = client.getresponse()
                if response.status != 200 or response.read(len(icon) + 1) != icon:
                    return False
            break
        except (OSError, HTTPException):
            if attempt == 3:
                return False
            time.sleep(0.25)
    if desktop and os.name == "nt":
        from ctypes import c_int, windll
        from ctypes.wintypes import HWND, LPCWSTR

        user = windll.user32
        user.FindWindowW.argtypes = (LPCWSTR, LPCWSTR)
        user.FindWindowW.restype = HWND
        user.IsWindowVisible.argtypes = (HWND,)
        user.SetForegroundWindow.argtypes = (HWND,)
        window = user.FindWindowW(None, "Home SIEM")
        if window:
            user.ShowWindow.argtypes = (HWND, c_int)
            user.ShowWindow(window, 9)  # SW_RESTORE
            if user.SetForegroundWindow(window) or user.IsWindowVisible(window):
                return True
    import webbrowser
    return webbrowser.open(f"http://127.0.0.1:{port}/")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    poll_parser = commands.add_parser("poll", help="Poll AT&T and local Windows telemetry")
    poll_parser.add_argument("--gateway", default="192.168.1.254")
    poll_parser.add_argument("--nat", action="store_true", help="Prompt for access code and collect NAT snapshots")
    poll_parser.add_argument("--gateway-admin", action="store_true", help="Prompt for access code and collect NAT and security configuration")
    poll_parser.add_argument("--windows-logins", action="store_true", help="Read the local Windows Security log")
    poll_parser.add_argument("--once", action="store_true")
    dashboard_parser = commands.add_parser("dashboard", help="Serve the dashboard on this PC only")
    dashboard_parser.add_argument("--port", type=int, default=8765)
    dashboard_parser.add_argument("--sealed", type=Path, metavar="VAULT_DB")
    dashboard_parser.add_argument("--usb-key", type=Path, metavar="KEY_FILE")
    dashboard_parser.add_argument("--view-only", action="store_true", help="Use a separate history poller")
    window = dashboard_parser.add_mutually_exclusive_group()
    window.add_argument("--open", action="store_true", help="Open the localhost dashboard in your browser")
    window.add_argument("--desktop", action="store_true", help="Open the dashboard in a Windows WebView2 window")
    dashboard_parser.add_argument("--gateway", default="192.168.1.254")
    dashboard_parser.add_argument("--interval", type=int, default=60)
    commands.add_parser("reset-password", help="Reset the local SIEM account password from this PC")
    commands.add_parser("interfaces", help="List TShark capture interfaces")
    capture_parser = commands.add_parser("capture", help="Continuously capture and import packets until stopped")
    capture_parser.add_argument("interface")
    capture_parser.add_argument("--batches", type=int, help="Stop after this many capture files (default: continuous)")
    capture_parser.add_argument("--interval", type=int, default=CAPTURE_INTERVAL, help="Seconds between capture files (default: 3)")
    run_parser = commands.add_parser("run", help="Start gateway polling, capture and dashboard together")
    run_parser.add_argument("interface", nargs="?", help="TShark interface (default: adapter routed to the gateway)")
    run_parser.add_argument("--gateway", default="192.168.1.254")
    run_parser.add_argument("--no-capture", action="store_true", help="Run gateway polling and dashboard without Wireshark capture")
    run_parser.add_argument("--windows-logins", action="store_true")
    run_parser.add_argument("--nat", action="store_true", help="Prompt for access code and collect NAT snapshots")
    run_parser.add_argument("--gateway-admin", action="store_true", help="Prompt for access code and collect NAT and security configuration")
    run_parser.add_argument("--port", type=int, default=8765)
    run_parser.add_argument("--batches", type=int, help="Stop after this many capture files (default: continuous)")
    run_parser.add_argument("--interval", type=int, default=CAPTURE_INTERVAL, help="Seconds between capture files (default: 3)")
    run_parser.set_defaults(once=False)
    import_parser = commands.add_parser("import", help="Import an existing Wireshark capture")
    import_parser.add_argument("file", type=Path)
    args = parser.parse_args(sys.argv[1:] or ["dashboard", "--open"])

    if args.command == "reset-password":
        from siem_history import PollLockUnavailable
        from siem_setup import reset_local_password

        if not sys.stdin.isatty():
            parser.error("Run reset-password in an interactive PowerShell or terminal window.")
        try:
            reset_local_password(ROOT, input, getpass)
        except PollLockUnavailable:
            parser.exit(2, "Close Home SIEM completely before resetting your password.\n")
        except ValueError as error:
            parser.exit(2, f"{error}\n")
        except OSError:
            parser.exit(2, "Could not update the local account. Check write access to the Home SIEM folder.\n")
        except EOFError:
            parser.exit(2, "Password reset cancelled. Run the command again to retry.\n")
        print("Local password reset. Open Home SIEM and sign in with the new password.")
        return

    # Keep the legacy code and views available for review. Gateway-only Step 1
    # has one polling entry point and leaves collection/management tools inactive.
    if args.command != "dashboard":
        parser.exit(2, "Legacy collection is unavailable in Step 1. Run python siem_history.py for gateway history.\n")

    if args.command == "poll":
        asyncio.run(poll(args))
    elif args.command == "dashboard":
        from siem_history import PollLockUnavailable, poll_lock
        from siem_setup import LocalSetup

        default_vault = ROOT / DEFAULT_VAULT
        if args.sealed is None and default_vault.is_file():
            args.sealed = default_vault
            if args.usb_key is None:
                args.usb_key = DEFAULT_USB_KEY
        if (args.sealed is None) != (args.usb_key is None):
            parser.error("--sealed and --usb-key must be used together")
        if args.interval < 1:
            parser.error("--interval must be positive")
        try:
            with poll_lock(ROOT / "siem-setup.lock"):
                try:
                    setup = LocalSetup(ROOT, ROOT / DB.name, args.sealed, args.usb_key, args)
                except (OSError, ValueError, sqlite3.Error):
                    raise SystemExit("Local SIEM configuration or vault could not be opened. Check its paths and restore from backup if needed.") from None
                try:
                    dashboard(args.port, open_browser=args.open, desktop=args.desktop, setup=setup)
                finally:
                    setup.close()
        except PollLockUnavailable:
            if (args.open or args.desktop) and reopen_existing_dashboard(args.port, args.desktop):
                return
            raise SystemExit(
                f"Home SIEM could not open a second dashboard session. Check http://127.0.0.1:{args.port} "
                "for the running dashboard, or check write access to the Home SIEM folder."
            ) from None
    elif args.command == "interfaces":
        subprocess.run([tshark(), "-D"], check=True)
    elif args.command in ("capture", "run"):
        if args.batches is not None and args.batches < 1:
            parser.error("--batches must be positive")
        if args.interval < 1:
            parser.error("--interval must be positive")
        if args.command == "run":
            run_all(args)
        else:
            capture(args)
    else:
        with closing(database()) as db:
            import_capture(db, args.file.resolve())


if __name__ == "__main__":
    try:
        main()
    except SystemExit as error:
        if error.code and os.name == "nt" and sys.stderr is None and "--desktop" in sys.argv:
            from ctypes import c_wchar_p, windll

            message = error.code if isinstance(error.code, str) else "Home SIEM could not start."
            windll.user32.MessageBoxW(None, c_wchar_p(message), c_wchar_p("Home SIEM"), 0x10)
        raise
    except KeyboardInterrupt:
        print("\nStopped.")
    except GatewayAccessError as error:
        raise SystemExit(str(error))
    except subprocess.CalledProcessError as error:
        raise SystemExit(error.stderr or f"Command failed with exit code {error.returncode}.")
