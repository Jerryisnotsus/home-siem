"""Local views over committed gateway history and stored alerts."""

from collections import defaultdict
from contextlib import closing
from datetime import datetime, timedelta, timezone
from html import escape
import ipaddress
import json
import re
import sqlite3
from urllib.parse import urlencode

from siem_detections import inventory_claims, is_local_address, latest_watch_inventory, resolve_watch_add, watch_target
from siem_ip_organizations import public_ip
from siem_workbench import DEFAULT_AUDIT_LIMIT, comment_editor, device_comments
import siem_firewall


PAGES = {
    "history-overview": ("Overview", "Gateway activity by hour, including the current hour."),
    "history-alerts": ("Alerts", "Review detections from complete gateway polls."),
    "history-devices": ("Device History", "See the addresses and online status reported at each observation."),
    "history-connections": ("Connection Search", "Search saved BGW320 NAT snapshots."),
    "firewall": ("Firewall", "Review events and configuration reported by the BGW320."),
    "firewall-configuration": ("Firewall", "Review settings and changes reported by the BGW320."),
    "history-timeline": ("Device Timeline", "Investigate observations, connections and alerts for one device."),
    "history-sources": ("Source Health", "Check what the gateway reports and when reads last succeeded."),
    "history-incidents": ("Alerts", "Review related detections together."),
    "history-rules": ("Alerts", "Manage detection thresholds and cooldowns."),
    "history-trusted": ("Device History", "Manage devices exempted from the New Device alert."),
    "history-re550": ("Device History", "Client observations reported by your TP-Link RE550."),
    "history-audit": ("Audit History", "Review dashboard actions and export detection history."),
}
PAGE_GROUPS = (
    ("Alerts views", (("history-alerts", "All Alerts"), ("history-incidents", "Incidents"),
                      ("history-rules", "Detection Rules"))),
    ("Device views", (("history-devices", "Device History"), ("history-timeline", "Timeline"),
                      ("history-trusted", "Trusted Devices"), ("history-re550", "TP-Link Clients"))),
    ("Firewall views", (("firewall", "Events"), ("firewall-configuration", "Configuration"))),
)
PAGE_PARENTS = {route: tabs[0][0] for _, tabs in PAGE_GROUPS for route, _ in tabs}
PAGE_SIZE = 100
DEVICE_STATUSES = {"": "Any Status", "online": "Online", "offline": "Offline"}
VERDICTS = {"": "All Verdicts", "unreviewed": "Unreviewed", "real": "Real", "false-alarm": "False Alarm"}
RULE_LABELS = {"watchlist-hit": "Watchlist Hit", "new-device": "New Device", "connection-spike": "Connection Spike"}


def local_time(stamp):
    if stamp is None:
        return None
    local = datetime.fromisoformat(stamp).astimezone().replace(tzinfo=None)
    return local.isoformat(sep=" ", timespec="milliseconds")


def display_mac(value):
    try:
        kind, mac = watch_target(value.removeprefix("mac:"))
    except ValueError:
        return value
    return ":".join(mac[index:index + 2].upper() for index in range(0, 12, 2)) if kind == "mac" else value


def address_list(addresses):
    items = []
    for address in addresses:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            label = "Address"
        else:
            label = f"IPv{ip.version}"
            if ip.version == 6 and ip.is_link_local:
                label += " link-local"
        items.append(f"<li><small>{label}</small><span>{escape(str(address))}</span>"
                     + organization_placeholder(str(address)) + "</li>")
    return f'<ul class="address-list">{"".join(items)}</ul>' if items else "—"


def preferred_ip(addresses, empty=None):
    return next((ip for ip in addresses if ipaddress.ip_address(ip).version == 4),
                addresses[0] if addresses else empty)


def field(query, name, default=""):
    value = query.get(name, [default])[0].strip()
    if len(value) > 100:
        raise ValueError(f"{name} is too long.")
    return value


def action_toast(message):
    return f'<p class="action-toast" role="status">{escape(message)}</p>' if message else ""


def selected_page(query):
    page = field(query, "page", "1")
    if not page.isascii() or not page.isdecimal() or len(page) > 18 or int(page) < 1:
        raise ValueError("Invalid page number.")
    return int(page)


def utc_bound(value):
    if not value:
        return ""
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.astimezone(timezone.utc).isoformat()
    except (ValueError, OverflowError, OSError):
        raise ValueError("Enter a valid local date and time.") from None


def search_filters(query, page):
    values = {key: field(query, key) for key in ("mac", "from", "to")}
    start, end = utc_bound(values["from"]), utc_bound(values["to"])
    if start and end and start >= end:
        raise ValueError("Start time must be before end time.")
    if not start and not end and page == "history-connections":
        start = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    params = {"start": start, "end": end}
    if values["mac"]:
        kind, mac = watch_target(values["mac"])
        if kind != "mac":
            raise ValueError("Enter a MAC Address for the MAC filter.")
        params["mac"] = mac
        values["mac"] = display_mac(mac)
    else:
        params["mac"] = ""
    values["ip"] = field(query, "ip")
    try:
        ip = ipaddress.ip_address(values["ip"]) if values["ip"] else None
        if ip is not None and getattr(ip, "scope_id", None):
            raise ValueError
    except ValueError:
        raise ValueError("Enter an IPv4 or IPv6 address without an interface zone.") from None
    params["ip"] = str(ip) if ip is not None else ""
    if page == "history-connections":
        values.update({key: field(query, key) for key in ("port", "protocol")})
        port = values["port"]
        if port and (not port.isascii() or not port.isdecimal() or len(port) > 5 or int(port) > 65535):
            raise ValueError("Enter a port from 0 to 65535.")
        params.update(port=int(port) if port else None, protocol=values["protocol"])
    else:
        status = field(query, "status")
        if status not in DEVICE_STATUSES:
            raise ValueError("Choose Any status, Online, or Offline.")
        values["status"] = status
        params["online"] = None if not status else int(status == "online")
    return values, params


def table(title, note, headings, rows, empty, toolbar=""):
    columns = "".join(f'<th scope="col">{escape(name)}</th>' for name in headings)
    body = "".join(rows) or f'<tr><td class="empty" colspan="{len(headings)}">{escape(empty)}</td></tr>'
    return (f'<section data-panel="{escape(title, quote=True)}"><h2>{escape(title)}</h2>'
            f'<p class="source">{escape(note)}</p>{toolbar}<div class="scroll"><table>'
            f'<thead><tr>{columns}</tr></thead><tbody>{body}</tbody></table></div></section>')


def cells(values):
    return "".join(f'<td class="wrap-cell">{display_value(value)}</td>' for value in values)


def organization_placeholder(value):
    if public_ip(value) is None:
        return ""
    return f'<small class="ip-organization" data-organization-ip="{escape(value, quote=True)}" hidden></small>'


def display_value(value):
    if value is None:
        return "—"
    text = str(value)
    return escape(text) + organization_placeholder(text.removesuffix(" (Last known)"))


def pager(route, values, page, last_page):
    if last_page == 1:
        return ""
    action = f"/{route}"
    filters = {name: value for name, value in values.items() if value}
    hidden = "".join(f'<input type="hidden" name="{name}" value="{escape(value, quote=True)}">'
                     for name, value in filters.items())
    neighbors = range(max(1, page - 2), min(last_page, max(4, page + 2)) + 1)
    def page_link(number):
        if number == page:
            return f'<span class="refresh" aria-current="page">{number}</span>'
        query = urlencode({**filters, "page": number})
        return f'<a class="refresh" data-update="page" href="{action}?{escape(query, quote=True)}#result-pages">{number}</a>'

    items = [page_link(number) for number in neighbors]
    if neighbors.start > 1 or neighbors.stop < last_page:
        items.append(
            '<details class="page-jump" data-key="page-jump">'
            '<summary class="refresh" aria-label="Jump to page">…</summary>'
            f'<form method="get" action="{action}#result-pages" data-update="page">{hidden}'
            '<label for="page-jump-input">Page</label>'
            f'<input id="page-jump-input" type="number" name="page" min="1" max="{last_page}" required value="{page}">'
            '<button type="submit">Go</button></form></details>'
        )
    if last_page not in neighbors:
        items.append(page_link(last_page))
    return f'<nav id="result-pages" class="history-pagination" aria-label="Results pages">{"".join(items)}</nav>'


def pull_age(stamp):
    observed = datetime.fromisoformat(stamp)
    seconds = max(0, int((datetime.now(timezone.utc) - observed).total_seconds()))
    if seconds >= 3600:
        amount, unit = seconds // 3600, "hour"
    elif seconds >= 60:
        amount, unit = seconds // 60, "minute"
    else:
        amount, unit = seconds, "second"
    plural = "" if amount == 1 else "s"
    return (f'<time data-pull-age datetime="{escape(stamp, quote=True)}" title="{escape(local_time(stamp), quote=True)}">'
            f'last {amount} {unit}{plural} ago</time>')


def snapshot_status(db=None):
    latest_complete = db.execute("""
        SELECT max(observed_at) FROM history_reads
        WHERE feed IN ('devices','connections') AND status='ok' AND poll_id = (
            SELECT poll_id FROM history_reads WHERE status='ok' AND feed IN ('devices','connections')
            GROUP BY poll_id HAVING count(*)=2 ORDER BY poll_id DESC LIMIT 1
        )
    """).fetchone()[0] if db is not None else None
    rows = []
    for feed, label in (("devices", "DevicePull"), ("connections", "ConnectionPull")):
        age = "Waiting for first pull"
        gap = ""
        if db is not None:
            latest = db.execute("""SELECT status,reason FROM history_reads WHERE feed=?
                                   ORDER BY poll_id DESC LIMIT 1""", (feed,)).fetchone()
            success = db.execute("""SELECT observed_at FROM history_reads WHERE feed=? AND status='ok'
                                    ORDER BY poll_id DESC LIMIT 1""", (feed,)).fetchone()
            if success:
                age = pull_age(success[0])
            if latest and latest[0] == "gap":
                if not success:
                    age = "No successful pull yet"
                reason = latest[1] or "Pull incomplete"
                gap = f'<small class="pull-gap">Gap · {escape(reason)}</small>'
        rows.append(f'<div class="pull-entry"><strong>{label}</strong> {age}{gap}</div>')
    complete = pull_age(latest_complete) if latest_complete else "None yet"
    return (f'<div id="gateway-pulls" aria-label="Gateway snapshot status">{"".join(rows)}'
            f'<div class="pull-complete">Last complete snapshot {complete}</div></div>')


def tool_disclosure(label, form, key, count=0, group=""):
    badge = f'<span class="tool-count">{count}</span>' if count else ""
    group_attr = f' name="{group}"' if group else ""
    return (f'<details class="tool-disclosure" data-key="{key}"{group_attr}>'
            f'<summary>{escape(label)}{badge}</summary>{form}</details>')


def filter_tokens(items):
    return "".join(f'<span class="filter-token"><span>{escape(label)}</span> {escape(value)}</span>'
                   for label, value in items)


def filter_toolbar(form, items, links=""):
    filters = tool_disclosure("Filters", form, "page-filters", len(items))
    return f'<div class="query-tools">{filters}{filter_tokens(items)}{links}</div>'


def history_form(route, values):
    labels = {"ip": "IP Address", "mac": "MAC Address", "port": "Port", "protocol": "Protocol",
              "from": "From (local time)", "to": "Before (local time)"}
    inputs = []
    active = []
    for name in ("ip", "mac", "port", "protocol", "from", "to"):
        if route == "history-devices" and name in ("from", "to"):
            continue
        if name in values:
            kind = "datetime-local" if name in ("from", "to") else "text"
            value = values[name]
            step = ""
            if kind == "datetime-local":
                step = ' step="0.001"'
                if value:
                    value = datetime.fromisoformat(utc_bound(value)).astimezone().replace(tzinfo=None).isoformat(timespec="milliseconds")
            if value:
                active.append((labels[name], value.replace("T", " ", 1) if kind == "datetime-local" else value))
            inputs.append(f'<label>{labels[name]}<input type="{kind}"{step} name="{name}" value="{escape(value, quote=True)}"></label>')
    if "status" in values:
        options = "".join(f'<option value="{key}"{" selected" if key == values["status"] else ""}>{label}</option>'
                          for key, label in DEVICE_STATUSES.items())
        inputs.append(f'<label>Online Status<select name="status">{options}</select></label>')
        if values["status"]:
            active.append(("Status", DEVICE_STATUSES[values["status"]]))
    form = (f'<form class="tool-form" action="/{route}" method="get" data-update="filter">'
            + "".join(inputs) + f'<button>Apply Filters</button><a class="refresh" href="/{route}">Clear All Filters</a></form>')
    return filter_toolbar(form, active)


DEVICE_FILTER = """
    FROM (
        SELECT *, row_number() OVER (PARTITION BY mac ORDER BY observed_at DESC,poll_id DESC) AS recency
        FROM ({inventory})
        WHERE observed_at>=:start AND (:end='' OR observed_at<:end) AND (:mac='' OR mac=:mac)
    ) d
    WHERE d.recency=1
      AND (:online IS NULL OR d.online=:online)
      AND (:ip='' OR d.mac IN (SELECT value FROM json_each(:ip_macs)))
"""
DEVICE_QUERY = """
    SELECT d.observed_at,d.mac,d.name,d.ip,
           (SELECT group_concat(a.ip, ', ') FROM history_device_addresses a
            WHERE d.source='BGW320' AND a.poll_id=d.poll_id AND a.mac=d.mac AND a.ip<>coalesce(d.ip,'')),
           CASE d.online WHEN 1 THEN 'Online' WHEN 0 THEN 'Offline' ELSE 'Last Seen' END,d.source
    {device_filter}
    ORDER BY d.online DESC,d.observed_at DESC,d.poll_id DESC,d.mac LIMIT :limit OFFSET :offset
"""


def re550_available(db):
    return bool(db.execute("SELECT 1 FROM sqlite_master WHERE name='re550_clients'").fetchone())


def device_queries(db):
    inventory = "SELECT poll_id,observed_at,mac,name,ip,online,'BGW320' AS source FROM history_devices"
    if re550_available(db):
        inventory += """ UNION ALL
            SELECT r.id,r.observed_at,c.mac,c.name,c.ip,
                   CASE WHEN r.id=(SELECT max(id) FROM re550_reads) THEN 1 END,'TP-Link RE550'
            FROM re550_clients c JOIN re550_reads r ON r.id=c.read_id"""
    sql_filter = DEVICE_FILTER.format(inventory=inventory)
    return sql_filter, DEVICE_QUERY.format(device_filter=sql_filter)

CONNECTION_OWNERS = """
          SELECT min(claim.mac) AS mac FROM (
              SELECT mac,ip FROM history_devices
              WHERE poll_id=c.poll_id AND online=1 AND ip IN (c.source_ip,c.destination_ip)
              UNION
              SELECT a.mac,a.ip FROM history_device_addresses a
              JOIN history_devices d ON d.poll_id=a.poll_id AND d.mac=a.mac
              WHERE a.poll_id=c.poll_id AND d.online=1 AND a.ip IN (c.source_ip,c.destination_ip)
          ) claim GROUP BY claim.ip HAVING count(*)=1
"""
CONNECTION_FILTER = f"""
    FROM history_connections c
    WHERE c.observed_at>=:start AND (:end='' OR c.observed_at<:end)
      AND (:ip='' OR :ip IN (c.source_ip,c.destination_ip) OR EXISTS (
          SELECT 1 FROM ({CONNECTION_OWNERS}) owner
          JOIN json_each(:ip_macs) matches ON matches.value=owner.mac
      ))
      AND (:port IS NULL OR :port IN (c.source_port,c.destination_port))
      AND (:protocol='' OR c.protocol=:protocol COLLATE NOCASE)
      AND (:mac='' OR :mac IN ({CONNECTION_OWNERS}))
"""
CONNECTION_QUERY = f"""
    SELECT c.observed_at,c.source_ip,c.source_port,c.destination_ip,c.destination_port,c.protocol,c.state,c.id
    {CONNECTION_FILTER}
    ORDER BY CASE
        WHEN upper(trim(c.state))='ESTABLISHED' THEN 0
        WHEN upper(trim(c.state)) IN ('CONNECTING','SYN_SENT','SYN_RECV','SYN_RECEIVED') THEN 1
        WHEN upper(trim(c.state)) IN ('FIN_WAIT','FIN_WAIT_1','FIN_WAIT_2','FIN_WAIT1','FIN_WAIT2',
                                       'CLOSE_WAIT','CLOSING','LAST_ACK','TIME_WAIT') THEN 2
        WHEN upper(trim(c.state)) IN ('CLOSE','CLOSED') THEN 3
        WHEN c.state IS NULL OR trim(c.state, ' -–—')='' THEN 5
        ELSE 4
    END, c.observed_at DESC,c.id DESC LIMIT :limit OFFSET :offset
"""


RE550_AT_TIME = """SELECT id FROM re550_reads WHERE observed_at<={stamp}
                   ORDER BY observed_at DESC,id DESC LIMIT 1"""


def connection_owners(db):
    if not re550_available(db):
        return CONNECTION_OWNERS
    snapshot = RE550_AT_TIME.format(stamp="c.observed_at")
    return CONNECTION_OWNERS + f""" UNION SELECT min(e.mac) FROM re550_clients e
        WHERE e.read_id=({snapshot}) AND e.ip IN(c.source_ip,c.destination_ip)
        GROUP BY e.ip HAVING count(*)=1"""

ALERT_FILTER = """
    FROM detection_alerts
    WHERE (:verdict='' OR (:verdict='unreviewed' AND verdict IS NULL) OR verdict=:verdict)
      AND (:mac='' OR subject=:mac OR subject='mac:' || :mac
           OR instr(',' || replace(coalesce(device,''), ' ', '') || ',', ',' || :mac || ',')>0)
      AND (:target='' OR subject=:target OR CASE WHEN json_valid(evidence) THEN json_extract(evidence,'$.ip') END=:target
           OR EXISTS (SELECT 1 FROM json_each(:ip_macs) m WHERE subject='mac:' || m.value
               OR subject=m.value OR instr(',' || replace(coalesce(device,''), ' ', '') || ',', ',' || m.value || ',')>0))
"""


def macs_for_ip(db, ip):
    if not ip:
        return []
    query = """
        SELECT mac FROM history_devices WHERE ip=?
        UNION SELECT mac FROM history_device_addresses WHERE ip=?
    """
    params = (ip, ip)
    if re550_available(db):
        query += " UNION SELECT mac FROM re550_clients WHERE ip=?"
        params += (ip,)
    return [mac for (mac,) in db.execute(query, params)]


def address_history_html(db, macs, cache):
    groups = []
    for candidate in macs:
        mac = candidate.removeprefix("mac:").strip()
        if not re.fullmatch(r"[0-9a-f]{12}", mac, re.I):
            continue
        if mac not in cache:
            extra = ("UNION ALL SELECT c.ip,r.observed_at FROM re550_clients c JOIN re550_reads r ON r.id=c.read_id "
                     "WHERE c.mac=? AND c.ip IS NOT NULL") if re550_available(db) else ""
            cache[mac] = db.execute(f"""
                SELECT ip,min(observed_at),max(observed_at) FROM (
                    SELECT ip,observed_at FROM history_devices WHERE mac=? AND ip IS NOT NULL
                    UNION ALL
                    SELECT a.ip,d.observed_at FROM history_device_addresses a
                    JOIN history_devices d USING(poll_id,mac) WHERE a.mac=?
                    {extra}
                ) GROUP BY ip ORDER BY max(observed_at) DESC,ip
            """, (mac, mac, mac) if extra else (mac, mac)).fetchall()
        rows = [f'<li data-history-ip="{escape(ip, quote=True)}"><strong>{escape(ip)}</strong>{organization_placeholder(ip)}'
                f'<dl><dt>First Observed</dt><dd>{local_time(first)}</dd>'
                f'<dt>Last Observed</dt><dd>{local_time(last)}</dd></dl></li>'
                for ip, first, last in cache[mac]]
        if rows:
            heading = f"<h4>{display_mac(mac)}</h4>" if len(macs) > 1 else ""
            groups.append(heading + f'<ul>{"".join(rows)}</ul>')
    if not groups:
        return ""
    return ('<div data-address-history><div class="address-history-toolbar"><h3>IP History</h3>'
            '<input type="search" data-address-search aria-label="Search IP History" placeholder="Search IPs"></div>'
            f'{"".join(groups)}<p data-address-empty hidden>No matching addresses.</p></div>')


def page_bounds(db, sql_filter, params, page):
    count = db.execute("SELECT count(*) " + sql_filter, params).fetchone()[0]
    last_page = max(1, (count + PAGE_SIZE - 1) // PAGE_SIZE)
    page = min(page, last_page)
    return page, last_page, {**params, "limit": PAGE_SIZE, "offset": (page - 1) * PAGE_SIZE}


def unlisted_connection_sources(db, params, re550_address):
    if params["mac"] or params["online"] is not None:
        return ""
    latest = db.execute("""
        SELECT c.poll_id,c.observed_at FROM history_reads c
        JOIN history_reads d USING(poll_id)
        WHERE c.feed='connections' AND c.status='ok' AND d.feed='devices' AND d.status='ok'
          AND c.observed_at>=:start AND (:end='' OR c.observed_at<:end)
        ORDER BY c.poll_id DESC LIMIT 1
    """, params).fetchone()
    if latest is None:
        return ""
    poll, stamp = latest
    addresses = {ip for (ip,) in db.execute("""
        SELECT ip FROM history_devices WHERE poll_id=? AND ip IS NOT NULL
        UNION SELECT ip FROM history_device_addresses WHERE poll_id=?
    """, (poll, poll))}
    if re550_available(db):
        addresses.update(ip for (ip,) in db.execute("SELECT DISTINCT ip FROM re550_clients WHERE ip IS NOT NULL"))
        if re550_address and db.execute("SELECT 1 FROM re550_reads WHERE status='ok' LIMIT 1").fetchone():
            addresses.add(re550_address)
    rows = []
    for ip, count in db.execute("""
        SELECT source_ip,count(*) FROM history_connections
        WHERE poll_id=? AND (?='' OR source_ip=?)
        GROUP BY source_ip ORDER BY count(*) DESC,source_ip
    """, (poll, params["ip"], params["ip"])):
        if ip in addresses or not is_local_address(ipaddress.ip_address(ip), addresses):
            continue
        url = "/history-connections?" + urlencode({"ip": ip})
        rows.append("<tr>" + cells((ip, local_time(stamp), count, "Unavailable"))
                    + f'<td><a class="refresh" href="{escape(url, quote=True)}">View Connections</a></td></tr>')
    if not rows:
        return ""
    return table("Traffic Sources Missing from Device List",
                 "The latest complete gateway poll showed traffic from local IPs missing from both device sources.",
                 ("Source IP", "Observed (Local)", "Connections", "MAC Address", "Action"),
                 rows, "No unlisted local traffic sources.")


def history_view(db, route, query, page, token="", sealed=False, re550_address=""):
    values, params = search_filters(query, route)
    params["ip_macs"] = json.dumps(macs_for_ip(db, params["ip"]))
    connection = route == "history-connections"
    if connection:
        owners = connection_owners(db)
        sql_filter = CONNECTION_FILTER.replace(CONNECTION_OWNERS, owners)
        query_sql = CONNECTION_QUERY.replace(CONNECTION_FILTER, sql_filter)
    else:
        sql_filter, query_sql = device_queries(db)
    page, last_page, params = page_bounds(db, sql_filter, params, page)
    rows = db.execute(query_sql, params).fetchall()
    headings = (("Observed (local)", "Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol", "State", "Action")
                if connection else ("Observed (local)", "MAC", "Device", "Primary IP", "Reported Status", "Source", "Action"))
    title = "Observed Connections" if connection else "Device Observations"
    note = "Default range: last 24 hours. " if connection else ""
    note += ("Established, connecting, closing, closed, then other states. Rows without a state appear last. "
             "Newest first within each group. "
             "IP search also follows devices that used that address in retained history. "
             "MAC filters use same-poll gateway matches and RE550 IP observations available at the time. Check Preview for conflicting reports."
             if connection else "Latest observation per MAC. IP search includes retained address history. "
             "Online devices appear first.")
    rendered = []
    history_cache = {}
    comments = device_comments(db) if not connection else {}
    for index, (stamp, *columns) in enumerate(rows):
        if connection:
            preview = (f'<a class="refresh" href="/history-connection-preview?id={columns[-1]}" '
                       'data-connection-preview aria-haspopup="dialog">Preview</a>')
            row = cells((local_time(stamp), *columns[:-1])) + f"<td>{preview}</td>"
        else:
            mac, name, ip, extra, status, source = columns
            addresses = ([ip] if ip else []) + (extra.split(", ") if extra else [])
            label = display_mac(mac)
            observed = local_time(stamp)
            identifier = f"device-details-{index}"
            facts = evidence_facts((("Device Name", name), ("MAC Address", label),
                                    ("Time Observed", observed), ("Reported Status", status), ("Source", source),
                                    ("Device Comment", comments.get(mac))))
            if sealed:
                facts += comment_editor(token, mac, comments.get(mac), "history-devices")
            ip_panel = (f'<h3>IPs in This Observation</h3>{address_list(addresses)}'
                        + address_history_html(db, [mac], history_cache))
            timeline_url = "/history-timeline?" + urlencode({"mac": label})
            timeline = f'<p><a class="refresh" href="{escape(timeline_url,quote=True)}">View Device Timeline</a></p>'
            details = detail_dialog(identifier, "Device Details", facts + detection_history_link(mac) + timeline, ip_panel)
            row = cells((observed, label, name, preferred_ip(addresses), status, source))
            row += f'<td>{preview_button(identifier, label)}{details}</td>'
        rendered.append(f"<tr>{row}</tr>")
    data = table(title, note, headings, rendered, "No observations match these filters.")
    results = pager(route, values, page, last_page) + data
    if not connection:
        unlisted = unlisted_connection_sources(db, params, re550_address)
        results = unlisted + results if params["ip"] else results + unlisted
    return history_form(route, values), results


def evidence_facts(facts):
    return '<dl>' + "".join(f"<dt>{label}</dt><dd>{display_value(value)}</dd>"
                           for label, value in facts if value is not None and value != "") + "</dl>"


def detail_dialog(identifier, title, details, secondary, footer="", opened=False, secondary_heading="Addresses"):
    open_attr = " open" if opened else ""
    autofocus = "" if footer else " autofocus"
    return (f'<dialog class="alert-evidence" id="{identifier}" aria-labelledby="{identifier}-title"{open_attr}>'
            f'<div class="evidence-heading"><h2 id="{identifier}-title">{escape(title)}</h2>'
            f'<form method="dialog"><button class="subtle"{autofocus}>Close</button></form></div>'
            f'<div class="evidence-columns"><div class="evidence-details"><h3>Details</h3>{details}</div>'
            f'<div class="evidence-addresses"><h3>{escape(secondary_heading)}</h3>'
            f'{secondary or "<p>No IP Addresses recorded.</p>"}</div></div>{footer}</dialog>')


def history_db(source):
    if hasattr(source, "read_db"):
        return source.read_db()
    return closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True, timeout=5))


def connection_preview(path, query):
    identifier = field(query, "id")
    if not identifier.isascii() or not identifier.isdecimal() or len(identifier) > 18:
        raise ValueError("Invalid connection ID.")
    with history_db(path) as db:
        db.execute("BEGIN")
        row = db.execute("""
            SELECT poll_id,observed_at,source_ip,source_port,destination_ip,destination_port,protocol,state
            FROM history_connections WHERE id=?
        """, (int(identifier),)).fetchone()
        if row is None:
            raise LookupError("This connection observation is no longer available.")
        poll, stamp, source, sport, destination, dport, protocol, state = row
        claims = defaultdict(dict)
        for ip, mac, name in db.execute("""
            SELECT d.ip,d.mac,d.name FROM history_devices d
            WHERE d.poll_id=:poll AND d.online=1 AND d.ip IN (:source,:destination)
            UNION
            SELECT a.ip,d.mac,d.name FROM history_device_addresses a
            JOIN history_devices d USING(poll_id,mac)
            WHERE a.poll_id=:poll AND d.online=1 AND a.ip IN (:source,:destination)
        """, {"poll": poll, "source": source, "destination": destination}):
            claims[ip][mac] = (name, "BGW320")
        if re550_available(db):
            snapshot = RE550_AT_TIME.format(stamp=":stamp")
            for ip, mac, name in db.execute(f"""SELECT ip,mac,name FROM re550_clients
                WHERE read_id=({snapshot}) AND ip IN (:source,:destination)""",
                                          {"stamp": stamp, "source": source, "destination": destination}):
                claims[ip][mac] = (name, "TP-Link RE550")
        macs = set()
        parts = []
        comments = device_comments(db)
        for heading, ip, port in (("Source", source, sport), ("Destination", destination, dport)):
            endpoint = [("IP Address", ip), ("Port", port if port is not None else "Not Reported")]
            owners = claims[ip]
            if len(owners) == 1:
                mac, (name, reported_by) = next(iter(owners.items()))
                macs.add(mac)
                endpoint += [("Device Name", name), ("MAC Address", display_mac(mac)), ("Device Source", reported_by),
                             ("Device Comment", comments.get(mac))]
            else:
                endpoint.append(("Device Match", "Multiple Devices Claimed This IP" if owners else "Unavailable"))
                for mac, (name, reported_by) in owners.items():
                    macs.add(mac)
                    endpoint.extend(((f"{reported_by} Device", name), (f"{reported_by} MAC", display_mac(mac))))
                    endpoint.append((f"Comment for {display_mac(mac)}", comments.get(mac)))
            parts.append(f"<h3>{heading}</h3>" + evidence_facts(endpoint))
        start = (datetime.fromisoformat(stamp) - timedelta(hours=24)).isoformat()
        first, last, count = db.execute("""
            SELECT min(observed_at),max(observed_at),count(DISTINCT poll_id)
            FROM history_connections WHERE observed_at BETWEEN ? AND ?
              AND source_ip=? AND source_port IS ? AND destination_ip=? AND destination_port IS ? AND protocol=?
        """, (start, stamp, source, sport, destination, dport, protocol)).fetchone()
        history = address_history_html(db, sorted(macs), {})
    details = evidence_facts((("Observed (Local)", local_time(stamp)), ("Protocol", protocol),
                              ("State", state if state and state.strip(" -–—") else "Not Reported"),
                              ("Gateway Poll", poll))) + "".join(parts)
    details += ('<h3>Same IP and Port Pair</h3><p>Saved observations in the 24 hours ending at this row.</p>'
                + evidence_facts((("First Observed", local_time(first)), ("Last Observed", local_time(last)),
                                  ("Polls With This Pair", count))))
    return detail_dialog("connection-preview", "Connection Details", details, history,
                         opened=True, secondary_heading="Device Addresses")


def preview_button(identifier, label):
    return (f'<button class="subtle" type="button" aria-haspopup="dialog" data-dialog="{identifier}" '
            f'aria-label="Preview {escape(label, quote=True)}">Preview</button>')


def detection_history_link(target, kind="mac"):
    params = {"mac": display_mac(target)} if kind == "mac" else {"target": target}
    url = "/history-alerts?" + urlencode(params)
    return f'<p><a class="refresh" data-update="history" href="{escape(url, quote=True)}">View History</a></p>'


def alert_evidence(db, identifier, rule, stamp, device, subject, raw, current_ips, comments=None, namespace=""):
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        data = {}
    if not isinstance(data, dict):
        data = {}

    addresses = data.get("ips")
    if not isinstance(addresses, list) or not addresses:
        ip = data.get("ip") or (subject if rule == "watchlist-hit" and not subject.startswith("mac:") else None)
        addresses = [ip] if ip else []
    candidates = [part.strip().removeprefix("mac:").lower() for part in (device or subject).split(",")]
    macs = [mac for mac in candidates if re.fullmatch(r"[0-9a-f]{12}", mac)]
    if not addresses and macs and isinstance(data.get("poll_id"), int):
        addresses = [ip for (ip,) in db.execute("""
            SELECT ip FROM history_devices WHERE poll_id=? AND mac IN (SELECT value FROM json_each(?)) AND ip IS NOT NULL
            UNION SELECT ip FROM history_device_addresses WHERE poll_id=? AND mac IN (SELECT value FROM json_each(?))
        """, (data["poll_id"], json.dumps(macs)) * 2)]
    latest = sorted({ip for mac in macs for ip in current_ips.get(mac, ())})
    title = RULE_LABELS.get(rule, "Alert Details")
    reason = {
        "watchlist-hit": "The gateway reported traffic involving a watched address.",
        "new-device": ("This MAC appeared for the first time in complete device history."
                       if data.get("basis") == "first-seen"
                       else "The gateway reported this device online and its MAC was missing from Trusted Devices."),
        "connection-spike": "The device had more connections than its configured threshold.",
    }.get(rule, "A detection was recorded for this snapshot.")
    factor = data.get("factor")
    facts = [
        ("Time Observed", local_time(stamp)),
        ("What Happened", reason),
        ("Device Name", data.get("name")),
        ("Reported Status", ("Online" if data["online"] else "Offline") if "online" in data else None),
        ("Device address", ", ".join(display_mac(part.strip()) for part in device.split(",")) if device else None),
        ("Matching Connections" if rule == "watchlist-hit" else "Connections Observed", data.get("connections")),
        ("Typical connection count", data.get("baseline")),
        ("Baseline days", data.get("baseline_days")),
        ("Spike threshold", f"{factor}× typical count" if factor is not None else None),
        ("Minimum connection count", data.get("minimum")),
    ]
    comments = device_comments(db) if comments is None else comments
    facts.extend((f"Comment for {display_mac(mac)}", comments.get(mac)) for mac in macs)
    connections = []
    sample = data.get("sample")
    for row in sample if isinstance(sample, list) else ():
        if not isinstance(row, list) or len(row) != 6:
            continue
        source, source_port, destination, destination_port, protocol, state = row
        details = evidence_facts((("From IP", source), ("Source Port", source_port),
                                  ("To IP", destination), ("Destination Port", destination_port),
                                  ("Protocol", str(protocol).upper() if protocol else "Unknown"),
                                  ("Connection State", state if state and str(state).strip(" -–—") else "Not Reported")))
        connections.append(f"<li>{details}</li>")

    content = evidence_facts(facts)
    recorded = f'<h3>IPs in This Alert</h3>{address_list(addresses)}'
    current = f'<h3>Current IPs</h3>{address_list(latest) if latest else "<p>No current IP reported.</p>"}'
    if connections:
        content += f'<h3>Sample Connections</h3><ul>{"".join(connections)}</ul>'
    dialog_id = f"{namespace}evidence-{identifier}"
    return (f'<button class="subtle" type="button" aria-haspopup="dialog" data-dialog="{dialog_id}">View Evidence</button>'
            + detail_dialog(dialog_id, title, content, recorded + current))


def alerts_view(db, query, page, token):
    verdict = field(query, "verdict")
    if verdict not in VERDICTS:
        raise ValueError("Invalid verdict filter.")
    mac_filter = field(query, "mac")
    ip_filter = field(query, "ip")
    target = field(query, "target")
    kind, target = watch_target(target) if target and not (mac_filter or ip_filter) else ("", "")
    mac_kind, mac = watch_target(mac_filter) if mac_filter else ("mac", target if kind == "mac" else "")
    ip_kind, ip_target = watch_target(ip_filter) if ip_filter else ("ip", target if kind == "ip" else "")
    if mac_kind != "mac":
        raise ValueError("Enter a MAC Address for the MAC filter.")
    if ip_kind != "ip":
        raise ValueError("Enter an IP Address for the IP filter.")
    shown_mac = display_mac(mac) if mac else ""
    target = mac or ip_target
    values = {"verdict": verdict, "mac": shown_mac, "ip": ip_target, "watch": field(query, "watch")}
    page, last_page, params = page_bounds(db, ALERT_FILTER,
                                          {"verdict": verdict, "target": ip_target, "mac": mac,
                                           "ip_macs": json.dumps(macs_for_ip(db, ip_target))}, page)
    rows = db.execute(f"""
        SELECT id,observed_at,rule,subject,device,evidence,closed_at,verdict,reviewed_at
        {ALERT_FILTER} ORDER BY id DESC LIMIT :limit OFFSET :offset
    """, params).fetchall()
    controls = "".join(f'<option value="{key}"{" selected" if key == verdict else ""}>{label}</option>'
                       for key, label in VERDICTS.items())
    return_input = f'<input type="hidden" name="target" value="{escape(target, quote=True)}">' if target else ""
    watch_input = f'<input type="hidden" name="watch" value="{escape(values["watch"], quote=True)}">' if values["watch"] else ""
    message = (query.get("action_result", [""])[0] or query.get("watch_result", [""])[0])[:1600]
    message = re.sub(r"\b[0-9a-fA-F]{12}\b", lambda match: display_mac(match[0]), message)
    if not message and target:
        message = f"Showing detections for {display_mac(target)}"
    notice = action_toast(message)
    form = ('<form class="tool-form" action="/history-alerts" data-update="filter">' + watch_input
            + f'<label>MAC Address<input name="mac" value="{escape(shown_mac, quote=True)}" placeholder="02:00:00:00:00:08"></label>'
            + f'<label>IP Address<input name="ip" value="{escape(ip_target, quote=True)}"></label>'
            + '<label>Verdict'
            f'<select name="verdict">{controls}</select></label><button>Apply Filters</button>'
            '<a class="refresh" href="/history-alerts">Clear All Filters</a></form>')
    items = [(label, value) for label, value in (("MAC", shown_mac), ("IP", ip_target),
                                                 ("Verdict", VERDICTS[verdict] if verdict else "")) if value]
    watchlist_link = '<button type="button" class="tool-link" id="watchlist-jump">Watchlist ↓</button>'
    form = f'<div id="detection-history">{filter_toolbar(form, items, watchlist_link)}</div>{notice}'
    rendered = []
    _, devices = latest_watch_inventory(db)
    current_ips = defaultdict(list)
    for ip, owners in inventory_claims(devices).items():
        if len(owners) == 1:
            current_ips[owners[0][0]].append(ip)
    for identifier, stamp, rule, subject, device, evidence, closed, current, reviewed in rows:
        display_device = ", ".join(display_mac(part.strip()) for part in (device or subject).split(","))
        rule_label = RULE_LABELS.get(rule, rule.replace("-", " ").replace("_", " ").title())
        verdict_key = current or "unreviewed"
        badge = f'<td><span class="verdict-badge verdict-{verdict_key}">{VERDICTS[verdict_key]}</span></td>'
        review = (f'<form class="alert-review" method="post" action="/history-verdict" data-update="verdict">'
                  f'<input type="hidden" name="token" value="{escape(token, quote=True)}">'
                  f'<input type="hidden" name="alert_id" value="{identifier}">'
                  f'{return_input}'
                  '<button class="subtle" name="verdict" value="real">Real</button>'
                  '<button class="subtle" name="verdict" value="false-alarm">False Alarm</button></form>')
        rendered.append("<tr>" + cells((identifier, local_time(stamp), rule_label, display_device,
                                        "Closed" if closed else "Active")) + badge + cells((local_time(reviewed),))
                        + '<td>' + alert_evidence(db, identifier, rule, stamp, device, subject, evidence, current_ips) + '</td>'
                        + f'<td>{review}</td></tr>')
    panel = table("Detection History", "Verdicts are saved locally and leave the detection episode unchanged.",
                  ("ID", "Observed (local)", "Rule", "Device / subject", "Episode", "Verdict",
                   "Reviewed (local)", "Evidence", "Review"), rendered, "No alerts match this filter.")
    return form, f'<div id="alert-results">{pager("history-alerts", values, page, last_page)}{panel}</div>'


def last_watch_addresses(db, mac):
    row = db.execute("""
        SELECT d.poll_id,d.ip,d.observed_at FROM history_devices d
        JOIN history_reads c ON c.poll_id=d.poll_id AND c.feed='connections' AND c.status='ok'
        WHERE d.mac=? AND (d.ip IS NOT NULL OR EXISTS (
            SELECT 1 FROM history_device_addresses a WHERE a.poll_id=d.poll_id AND a.mac=d.mac
        ))
        ORDER BY d.observed_at DESC,d.poll_id DESC LIMIT 1
    """, (mac,)).fetchone()
    extender = db.execute("""SELECT c.ip,r.observed_at FROM re550_clients c
        JOIN re550_reads r ON r.id=c.read_id WHERE c.mac=? AND c.ip IS NOT NULL
        ORDER BY r.observed_at DESC,r.id DESC LIMIT 1""", (mac,)).fetchone() if re550_available(db) else None
    if extender and (row is None or extender[1] > row[2]):
        return [extender[0]], extender[1]
    if row is None:
        return [], None
    poll_id, primary, stamp = row
    extra = db.execute("SELECT ip FROM history_device_addresses WHERE poll_id=? AND mac=? ORDER BY ip", (poll_id, mac))
    return list(dict.fromkeys(([primary] if primary else []) + [ip for (ip,) in extra])), stamp


def watch_confirmation(path, query, token):
    action = field(query, "action")
    if action not in ("add", "remove"):
        raise ValueError("Choose Add Watch or Remove.")
    input_kind, value = watch_target(field(query, "target"))
    with history_db(path) as db:
        db.execute("BEGIN")
        kind, target = input_kind, value
        if action == "add":
            kind, target, _, _, _ = resolve_watch_add(db, input_kind, value)
        else:
            sql = ("SELECT 1 FROM detection_watchlist_mac WHERE mac=?" if kind == "mac"
                   else "SELECT 1 FROM detection_watchlist WHERE ip=?")
            if not db.execute(sql, (target,)).fetchone():
                raise ValueError("This watch has already been removed.")
        label = display_mac(target)
        facts = [("Watch Target", label), ("Watch Type", "MAC-linked" if kind == "mac" else "Fixed IP")]
        if kind == "mac":
            device = db.execute("""
                SELECT name,online,observed_at FROM history_devices WHERE mac=?
                ORDER BY observed_at DESC,poll_id DESC LIMIT 1
            """, (target,)).fetchone()
            if device:
                name, online, stamp = device
                facts += [("Device Name", name), ("Reported Status", "Online" if online else "Offline"),
                          ("Last Observed", local_time(stamp))]
            elif re550_available(db):
                device = db.execute("""SELECT c.name,r.observed_at FROM re550_clients c
                    JOIN re550_reads r ON r.id=c.read_id WHERE c.mac=? ORDER BY r.id DESC LIMIT 1""", (target,)).fetchone()
                if device:
                    name, stamp = device
                    facts += [("Device Name", name), ("Device Source", "TP-Link RE550"),
                              ("Last Observed", local_time(stamp))]
            facts.append(("Device Comment", device_comments(db).get(target)))
            ips, _ = last_watch_addresses(db, target)
            addresses = f'<h3>Most Recently Reported IPs</h3>{address_list(ips)}'
            addresses += address_history_html(db, [target], {})
            match = f":target IN ({connection_owners(db)})"
        else:
            addresses = address_list([target])
            match = ":target IN (c.source_ip,c.destination_ip)"
        recent = []
        cutoff = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        for stamp, source, sport, destination, dport, protocol, state in db.execute(f"""
            SELECT observed_at,source_ip,source_port,destination_ip,destination_port,protocol,state
            FROM history_connections c WHERE observed_at>=:cutoff AND ({match}) ORDER BY observed_at DESC,id DESC LIMIT 8
        """, {"target": target, "cutoff": cutoff}):
            recent.append("<li>" + evidence_facts((("Observed", local_time(stamp)), ("Source IP", source),
                          ("Source Port", sport), ("Destination IP", destination), ("Destination Port", dport),
                          ("Protocol", protocol), ("State", state))) + "</li>")
    connections = f'<ul>{"".join(recent)}</ul>' if recent else "<p>No saved connections in the last 24 hours.</p>"
    details = evidence_facts(facts) + addresses
    if action == "remove":
        details = "<p><strong>Are you sure you want to remove this watch?</strong></p>" + details
    hidden = "".join(f'<input type="hidden" name="{key}" value="{escape(item, quote=True)}">'
                     for key, item in (("token", token), ("action", action), ("target", value), ("expected", f"{kind}:{target}")))
    label = "Add Watch" if action == "add" else "Remove Watch"
    footer = ('<div class="watch-confirm-actions">'
              '<form method="dialog"><button class="subtle" autofocus>Cancel</button></form>'
              f'<form method="post" action="/history-watch" data-update="watch" data-confirmed>{hidden}'
              f'<button class="confirm-{action}" type="submit">{label}</button></form></div>')
    return detail_dialog("watch-confirmation", label, details, f"<p>Last 24 hours</p>{connections}", footer,
                         opened=True, secondary_heading="Recent Connections")


def watchlist_view(db, query):
    add = ('<form class="tool-form" action="/history-watch-preview" data-watch-preview>'
           + '<label>IP or MAC to watch'
           '<input name="target" maxlength="100" required></label>'
           '<button name="action" value="add">Add Watch</button></form>')
    target_filter = field(query, "watch")
    kind_filter, target_filter = watch_target(target_filter) if target_filter else ("", "")
    matched_macs = set(macs_for_ip(db, target_filter)) if kind_filter == "ip" else {target_filter}
    filters = {key: field(query, key) for key in ("mac", "ip", "target", "verdict", "page")}
    filters = {key: value for key, value in filters.items() if value}
    hidden = "".join(f'<input type="hidden" name="{key}" value="{escape(value, quote=True)}">'
                     for key, value in filters.items())
    reset = "/history-alerts" + ("?" + urlencode(filters) if filters else "")
    search = ('<form class="tool-form" action="/history-alerts" data-update="watch">' + hidden
              + f'<label>Search Watches by IP or MAC<input name="watch" value="{escape(display_mac(target_filter), quote=True)}"></label>'
              + f'<button>Search Watches</button><a class="refresh" data-update="watch" href="{escape(reset, quote=True)}">Clear Watch Search</a></form>')
    entries = []
    _, devices = latest_watch_inventory(db)
    inventory = inventory_claims(devices, online_only=False)
    names = {mac: name for mac, name, *_ in devices}
    for (ip,) in db.execute("SELECT ip FROM detection_watchlist ORDER BY ip"):
        if is_local_address(ipaddress.ip_address(ip), inventory):
            entries.append((ip, "Legacy local watch (paused)", [], [], None, None))
        else:
            entries.append((ip, "Fixed IP", [ip], [], None, None))
    for mac, stamp, ips, ambiguous in db.execute("""
        SELECT w.mac,r.observed_at,r.ips,r.ambiguous
        FROM detection_watchlist_mac w LEFT JOIN detection_watch_resolution r ON r.mac=w.mac
        ORDER BY w.mac
    """):
        addresses = json.loads(ips) if ips is not None else []
        conflicts = json.loads(ambiguous) if ambiguous is not None else []
        name = names.get(mac)
        if not name:
            previous = db.execute("""
                SELECT name FROM history_devices WHERE mac=? AND name IS NOT NULL AND trim(name)<>''
                ORDER BY observed_at DESC,poll_id DESC LIMIT 1
            """, (mac,)).fetchone()
            name = previous[0] if previous else None
            if not name and re550_available(db):
                previous = db.execute("""SELECT name FROM re550_clients WHERE mac=? AND name IS NOT NULL
                    ORDER BY read_id DESC LIMIT 1""", (mac,)).fetchone()
                name = previous[0] if previous else None
        entries.append((mac, "MAC-linked", addresses, conflicts, local_time(stamp), name))
    rows = []
    history_cache = {}
    comments = device_comments(db)
    for index, (target, kind, addresses, conflicts, checked, name) in enumerate(entries):
        if target_filter and target != target_filter and target not in matched_macs and target_filter not in addresses:
            continue
        label = display_mac(target)
        identifier = f"watch-details-{index}"
        empty = "Awaiting complete poll" if kind == "MAC-linked" and checked is None else "Unresolved"
        if kind.startswith("Legacy"):
            empty = "Paused"
        last, last_seen = last_watch_addresses(db, target) if kind == "MAC-linked" and not addresses else ([], None)
        current = preferred_ip(addresses)
        last_ip = preferred_ip(last)
        if current is None:
            current = f"{last_ip} (Last known)" if last_ip is not None else empty
        facts = evidence_facts((("Device Name", name), ("Target", label), ("Watch Type", kind),
                                ("Device Comment", comments.get(target)),
                                ("Last Checked", checked)))
        addresses_html = address_list(addresses) if addresses else f"<p>{empty}</p>"
        ip_panel = f'<h3>Current IPs</h3>{addresses_html}'
        if last:
            ip_panel += f'<h3>Last Known IPs</h3>{address_list(last)}'
            ip_panel += evidence_facts((("Time Observed", local_time(last_seen)),))
        if conflicts:
            ip_panel += f'<h3>Ambiguous IPs</h3>{address_list(conflicts)}'
        if kind == "MAC-linked":
            ip_panel += address_history_html(db, [target], history_cache)
        details = facts + detection_history_link(target, "mac" if kind == "MAC-linked" else "ip")
        remove = ('<form action="/history-watch-preview" data-watch-preview>'
                  + f'<input type="hidden" name="target" value="{escape(target, quote=True)}">'
                  f'<button class="subtle" name="action" value="remove" aria-label="Remove watch {escape(label, quote=True)}">'
                  'Remove</button></form>')
        actions = (f'<div class="watch-actions">{preview_button(identifier, label)}{remove}</div>'
                   + detail_dialog(identifier, "Watch Details", details, ip_panel))
        rows.append("<tr>" + cells((label, name, kind, current)) + f"<td>{actions}</td></tr>")
    search_label = [("IP" if kind_filter == "ip" else "MAC", display_mac(target_filter))] if target_filter else []
    toolbar = ('<div class="query-tools watchlist-tools">'
               + tool_disclosure("Search", search, "watch-search", group="watch-tools")
               + tool_disclosure("Add Watch", add, "watch-add", group="watch-tools")
               + filter_tokens(search_label) + '</div>')
    panel = table("Watchlist", "Local IP watches follow their MAC. External IP watches stay fixed.",
                  ("Target", "Device Name", "Type", "IP Address", "Action"),
                  rows, "No matching watches." if target_filter else "No watches yet.", toolbar)
    return f'<div id="watchlist">{panel}</div>'


def read_page(path, route, query, token, can_connect_re550=False, re550_address="", audit_limit=DEFAULT_AUDIT_LIMIT):
    from siem_workbench import workspace_view
    page = selected_page(query)
    empty = '<p class="scope-note">Start the gateway poller to create history.</p>'
    if not hasattr(path, "read_db") and not path.is_file():
        return "", empty, snapshot_status()
    with history_db(path) as db:
        # All queries for a page see one committed snapshot; release before sending HTML.
        db.execute("BEGIN")
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='history_reads'").fetchone():
            return "", empty, snapshot_status()
        status = snapshot_status(db)
        if route == "history-alerts":
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='detection_alerts'").fetchone():
                return "", '<p class="scope-note">Start the Step 2 poller to create alert history.</p>', status
            form, content = alerts_view(db, query, page, token)
            content += watchlist_view(db, query)
        elif route == "firewall":
            form, content = firewall_view(db, query, page)
        elif route == "history-re550":
            from siem_re550 import client_view
            if not db.execute("SELECT 1 FROM sqlite_master WHERE name='re550_reads'").fetchone():
                return "", '<p class="scope-note">RE550 history is unavailable.</p>', status
            form, content = client_view(db, token, can_connect_re550, re550_address)
        elif route == "firewall-configuration":
            from siem_workbench import config_history
            available = bool(db.execute("SELECT 1 FROM sqlite_master WHERE name='firewall_config_samples'").fetchone())
            form, content = "", firewall_config_panels(db, available)
            if available:
                content += config_history(db)
        elif route in ("history-overview", "history-timeline", "history-sources", "history-incidents",
                       "history-rules", "history-trusted", "history-audit"):
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='siem_audit'").fetchone():
                return "", '<p class="scope-note">Start the updated poller to initialize these views.</p>', status
            form, content = workspace_view(db, route, query, token, hasattr(path, "read_db"), page, audit_limit)
            form = action_toast(query.get("action_result", [""])[0][:300]) + form
        else:
            form, content = history_view(db, route, query, page, token, hasattr(path, "read_db"), re550_address)
            form = action_toast(query.get("action_result", [""])[0][:300]) + form
        for label, tabs in PAGE_GROUPS:
            if any(route == path for path, _ in tabs):
                links = "".join(f'<a href="/{path}" aria-current="{"page" if route == path else "false"}">{caption}</a>'
                                for path, caption in tabs)
                form = f'<nav class="alert-tabs" aria-label="{label}">{links}</nav>' + form
                break
        return form, content, status


FIREWALL_FILTER = """
    FROM firewall_events
    WHERE event_at>=:start AND (:end='' OR event_at<:end)
      AND (:ip='' OR :ip IN (source_ip,destination_ip))
      AND (:protocol='' OR protocol=:protocol COLLATE NOCASE)
      AND (:reason='' OR instr(lower(reason),lower(:reason))>0)
"""

FIREWALL_FEED_NAMES = {"firewall": "Firewall Log", "firewall_status": "Firewall Status",
                       "firewall_advanced": "Advanced Firewall"}


def firewall_config_panels(db, available):
    legacy = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='router_samples'").fetchone()
    configs = []
    for feed in siem_firewall.CONFIG_FEEDS:
        sample = db.execute("""
            SELECT collected_at,payload FROM firewall_config_samples WHERE feed=? ORDER BY poll_id DESC LIMIT 1
        """, (feed,)).fetchone() if available else None
        source = "History Poller"
        if not sample and legacy:
            sample = db.execute("""
                SELECT collected_at,payload FROM router_samples WHERE feed=? ORDER BY id DESC LIMIT 1
            """, (feed,)).fetchone()
            source = "Saved Legacy Sample"
        stamp, payload = (local_time(sample[0]), json.loads(sample[1])) if sample else (None, {})
        for key, name in siem_firewall.CONFIG_LABELS[feed].items():
            value = payload.get(key)
            state = "Enabled" if value is True else "Disabled" if value is False else "Unavailable"
            configs.append("<tr>" + cells((name, state, stamp, source if sample else None)) + "</tr>")
    return table("Firewall Configuration", "Settings reported by the gateway.",
                 ("Setting", "State", "Last Read (Local)", "Source"), configs, "No settings have been read.")


def firewall_pull_cards(db):
    cards = []
    for feed, label in FIREWALL_FEED_NAMES.items():
        row = db.execute("""
            SELECT observed_at,status,reason FROM history_reads WHERE feed=? ORDER BY poll_id DESC LIMIT 1
        """, (feed,)).fetchone()
        success = db.execute("""
            SELECT observed_at FROM history_reads WHERE feed=? AND status='ok' ORDER BY poll_id DESC LIMIT 1
        """, (feed,)).fetchone()
        stamp, state, reason = row or (None, "waiting", None)
        style, caption = {"ok": ("ok", "OK"), "gap": ("gap", "Gap")}.get(state, ("waiting", "Waiting"))
        latest = local_time(stamp) or "—"
        last_success = local_time(success[0]) if success else "—"
        gap = f'<p class="firewall-gap-reason">{escape(reason)}</p>' if reason else ""
        cards.append(f'<article class="firewall-card firewall-{style}"><h2>{escape(label)}</h2>'
                     f'<strong>{caption}</strong><dl><dt>Latest Read</dt><dd>{latest}</dd>'
                     f'<dt>Last Success</dt><dd>{last_success}</dd></dl>{gap}</article>')
    return f'<div class="firewall-cards" role="region" aria-label="Firewall Pull Status">{"".join(cards)}</div>'


def firewall_view(db, query, page):
    values = {key: field(query, key) for key in ("ip", "protocol", "reason", "from", "to")}
    ip = values["ip"]
    if ip:
        kind, ip = watch_target(ip)
        if kind != "ip":
            raise ValueError("Enter an IPv4 or IPv6 address.")
    start, end = utc_bound(values["from"]), utc_bound(values["to"])
    if start and end and start >= end:
        raise ValueError("Start time must be before end time.")
    if not start and not end:
        start = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(timespec="microseconds")
    labels = (("ip", "IP Address"), ("protocol", "Protocol"), ("reason", "Reason"),
              ("from", "From (Local Time)"), ("to", "Before (Local Time)"))
    inputs = []
    active = []
    for key, label in labels:
        value = values[key]
        kind = "text"
        if key in ("from", "to"):
            kind = "datetime-local"
            if value:
                value = datetime.fromisoformat(utc_bound(value)).astimezone().replace(tzinfo=None).isoformat(timespec="seconds")
        if value:
            active.append((label, value))
        inputs.append(f'<label>{label}<input type="{kind}" name="{key}" value="{escape(value, quote=True)}"></label>')
    form = ('<form class="tool-form" action="/firewall" method="get" data-update="filter">' + "".join(inputs)
            + '<button>Apply Filters</button><a class="refresh" href="/firewall">Clear All Filters</a></form>')
    controls = filter_toolbar(form, active)
    available = bool(db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='firewall_events'").fetchone())
    events = []
    counts = []
    last_page = 1
    if available:
        params = {**values, "ip": ip, "start": start, "end": end}
        page, last_page, params = page_bounds(db, FIREWALL_FILTER, params, page)
        for entry, stamp, collected, source, destination, sport, dport, protocol, reason in db.execute(f"""
            SELECT entry_number,event_at,collected_at,source_ip,destination_ip,source_port,destination_port,protocol,reason
            {FIREWALL_FILTER} ORDER BY event_at DESC,id DESC LIMIT :limit OFFSET :offset
        """, params):
            events.append((entry, local_time(stamp), local_time(collected), source, destination,
                           sport, dport, protocol, reason, stamp))
        counts = db.execute(f"SELECT reason,count(*) {FIREWALL_FILTER} GROUP BY reason ORDER BY count(*) DESC,reason", params).fetchall()
    source = "The router reports a reason for each logged event. The log has no explicit Allowed or Blocked field."
    headings = ["Entry", "Router Time (Local)", "Collected (Local)", "Source IP", "Destination IP"]
    has_ports = any(row[5] is not None or row[6] is not None for row in events)
    if has_ports:
        headings.extend(("Source Port", "Destination Port"))
    comments = device_comments(db)
    extender_available = bool(comments) and re550_available(db)
    devices_at = {}
    rows = []
    for *event, stamp in events:
        facts = []
        if comments:
            if stamp not in devices_at:
                cutoff = (datetime.fromisoformat(stamp) - timedelta(minutes=5)).isoformat()
                poll = db.execute("""SELECT poll_id,status FROM history_reads WHERE feed='devices'
                    AND observed_at BETWEEN ? AND ? ORDER BY observed_at DESC,poll_id DESC LIMIT 1""",
                                  (cutoff, stamp)).fetchone()
                extender = db.execute("""SELECT id,status FROM re550_reads WHERE observed_at BETWEEN ? AND ?
                    ORDER BY observed_at DESC,id DESC LIMIT 1""", (cutoff, stamp)).fetchone() if extender_available else None
                devices_at[stamp] = (poll[0] if poll and poll[1] == "ok" else None,
                                     extender[0] if extender and extender[1] == "ok" else None)
            poll_id, extender_id = devices_at[stamp]
            if poll_id is not None or extender_id is not None:
                for label, ip in zip(("Source", "Destination"), event[3:5]):
                    owners = {mac for (mac,) in db.execute("""SELECT mac FROM history_devices WHERE poll_id=:poll AND online=1 AND ip=:ip
                        UNION SELECT a.mac FROM history_device_addresses a JOIN history_devices d USING(poll_id,mac)
                        WHERE a.poll_id=:poll AND d.online=1 AND a.ip=:ip""", {"poll": poll_id, "ip": ip})}
                    if extender_id is not None:
                        owners.update(mac for (mac,) in db.execute(
                            "SELECT mac FROM re550_clients WHERE read_id=? AND ip=?", (extender_id, ip)))
                    if len(owners) == 1:
                        mac = next(iter(owners))
                        if mac in comments:
                            facts.append(f"{label} ({display_mac(mac)}): {comments[mac]}")
        columns = event if has_ports else event[:5] + event[7:]
        rows.append("<tr>" + cells([*columns, " · ".join(facts)]) + "</tr>")

    empty = "No matching firewall events." if available else "Start the history poller to collect firewall events."
    panels = (firewall_pull_cards(db) + controls + pager("firewall", values, page, last_page)
              + table("Firewall Events", source, [*headings, "Protocol", "Reason", "Device Comments"], rows, empty)
              + table("Counts by Reason", "Includes all events matching the filters.",
                      ("Reason", "Events"), ("<tr>" + cells(row) + "</tr>" for row in counts),
                      "No events match these filters."))
    return "", panels
