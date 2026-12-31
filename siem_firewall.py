"""Read-only firewall collection and storage for the BGW320."""

from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import ipaddress
import json


SCHEMA = """
CREATE TABLE IF NOT EXISTS firewall_events (
    id INTEGER PRIMARY KEY,
    event_key TEXT NOT NULL, occurrence INTEGER NOT NULL,
    entry_number INTEGER NOT NULL, router_timestamp TEXT NOT NULL, event_at TEXT NOT NULL,
    collected_at TEXT NOT NULL, source_ip TEXT NOT NULL, destination_ip TEXT NOT NULL,
    source_port INTEGER, destination_port INTEGER, protocol TEXT NOT NULL, reason TEXT NOT NULL,
    UNIQUE (event_key, occurrence)
);
CREATE INDEX IF NOT EXISTS firewall_event_time ON firewall_events(event_at DESC,id DESC);
CREATE TABLE IF NOT EXISTS firewall_config_samples (
    poll_id INTEGER REFERENCES history_polls(id) ON DELETE CASCADE,
    feed TEXT NOT NULL, collected_at TEXT NOT NULL, payload TEXT NOT NULL,
    PRIMARY KEY (poll_id,feed)
);
CREATE INDEX IF NOT EXISTS firewall_config_latest ON firewall_config_samples(feed,poll_id);
"""

CONFIG_LABELS = {
    "firewall_status": {
        "packet_filter_enabled": "Packet Filter",
        "firewall_advanced_enabled": "Advanced Firewall",
        "ip_passthrough_enabled": "IP Passthrough",
        "nat_default_server_enabled": "NAT Default Server",
    },
    "firewall_advanced": {
        "drop_icmp_to_lan": "Drop ICMP Echo Requests to LAN",
        "drop_icmp_to_device_lan": "Drop ICMP Echo Requests to Gateway (LAN)",
        "drop_icmp_to_device_wan": "Drop ICMP Echo Requests to Gateway (WAN)",
        "sip_alg": "SIP ALG",
        "esp_alg": "ESP ALG",
        "reflexive_acl": "IPv6 Reflexive ACL",
    },
}
CONFIG_FEEDS = tuple(CONFIG_LABELS)
FEEDS = ("firewall", *CONFIG_FEEDS)
ADVANCED_CONTROLS = ("downstream_echo_rqst_drop", "downstream_echo_rqst_drop_lan",
                     "icmp_downstream_echo_rqst_drop_wan", "reflexive", "algesp", "algsip")
STATUS_LABELS = ("Packet Filter", "IP Passthrough", "NAT Default Server", "Firewall Advanced")
LOG_HEADERS = ("no", "datetime", "sourceip", "destinationip", "proto", "reason")


def firewall_page(page):
    from home_siem import authenticated_gateway_page

    return authenticated_gateway_page(page)


def firewall_rows(page):
    from att_gateway.parser import parse_firewall_log

    soup = firewall_page(page)
    table = soup.find("table", class_="grid")
    if not table or not table.thead or not table.tbody:
        raise ValueError("Firewall log table is missing.")
    headings = ["".join(ch for ch in th.get_text(strip=True).lower() if ch.isalnum())
                for th in table.thead.find_all("th")]
    # The installed gateway parser reads the first six columns in this order.
    if tuple(headings[:6]) != LOG_HEADERS:
        raise ValueError("Firewall log headings are unrecognized.")
    source_port_col = headings.index("sourceport") if "sourceport" in headings[6:] else None
    destination_port_col = headings.index("destinationport") if "destinationport" in headings[6:] else None
    cells = [[cell.get_text(strip=True) for cell in row.find_all("td")]
             for row in table.tbody.find_all("tr")]
    if len(cells) == 1 and len(cells[0]) == 1 and cells[0][0].casefold().rstrip(".") in (
            "no entries", "no log entries", "no firewall log entries"):
        return []
    if any(len(row) != len(headings) for row in cells):
        raise ValueError("Firewall log contains an incomplete row.")
    # Give the existing parser only the verified table, excluding unrelated page chrome.
    entries = parse_firewall_log(str(table)).entries
    if len(entries) != len(cells):
        raise ValueError("Firewall log parser could not read every row.")
    rows = []
    for entry, row in zip(entries, cells):
        if not row[0].isascii() or not row[0].isdecimal() or len(row[0]) > 18 or entry.entry_number != int(row[0]):
            raise ValueError("Firewall log contains an invalid entry number.")
        if not entry.protocol or not entry.reason:
            raise ValueError("Firewall log contains a missing protocol or reason.")
        router_stamp = entry.timestamp
        if "T" not in router_stamp and " " not in router_stamp:
            raise ValueError("Firewall log contains a timestamp without a time of day.")
        # The tested BGW320 clock matches PC local wall time and omits an offset.
        # Preserve an explicit offset if another firmware emits one.
        observed = datetime.fromisoformat(router_stamp).astimezone(timezone.utc).isoformat(timespec="microseconds")
        source, destination = (str(ipaddress.ip_address(ip)) for ip in (entry.source_ip, entry.destination_ip))
        ports = []
        for column in (source_port_col, destination_port_col):
            value = row[column] if column is not None else ""
            if not value or value in ("-", "—", "---"):
                ports.append(None)
            elif value.isascii() and value.isdecimal() and int(value) <= 65535:
                ports.append(int(value))
            else:
                raise ValueError("Firewall log contains an invalid port.")
        rows.append((entry.entry_number, router_stamp, observed, source, destination, *ports,
                     entry.protocol, entry.reason))
    return rows


def firewall_config(feed, page):
    from dataclasses import asdict
    from att_gateway.parser import (_extract_select_value, _extract_value, parse_firewall_advanced,
                                    parse_firewall_status)
    soup = firewall_page(page)
    if feed == "firewall_status":
        values = [_extract_value(soup, label) for label in STATUS_LABELS]
        parse = parse_firewall_status
    else:
        values = [_extract_select_value(soup, key) for key in ADVANCED_CONTROLS]
        parse = parse_firewall_advanced
    if any(value is None or value.casefold() not in ("on", "off") for value in values):
        raise ValueError("Firewall configuration page is incomplete or unrecognized.")
    return asdict(parse(page))


def save_events(db, collected_at, rows):
    occurrences = Counter()
    for entry, router_stamp, observed, source, destination, sport, dport, protocol, reason in rows:
        # Entry numbers are display ordinals and can change between reads.
        fingerprint = json.dumps((router_stamp, observed, source, destination, sport, dport, protocol, reason))
        key = sha256(fingerprint.encode()).hexdigest()
        occurrences[key] += 1
        db.execute("""
            INSERT INTO firewall_events(event_key,occurrence,entry_number,router_timestamp,event_at,collected_at,
                                        source_ip,destination_ip,source_port,destination_port,protocol,reason)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(event_key,occurrence) DO NOTHING
        """, (key, occurrences[key], entry, router_stamp, observed, collected_at, source, destination,
              sport, dport, protocol, reason))


def save_config(db, poll_id, feed, collected_at, payload):
    db.execute("INSERT INTO firewall_config_samples VALUES (?,?,?,?)",
               (poll_id, feed, collected_at, json.dumps(payload)))
