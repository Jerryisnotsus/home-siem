"""Device investigations, incident review and dashboard activity."""

from collections import Counter
import csv
from datetime import date, datetime, timedelta, timezone
from html import escape
import io
import json
from itertools import groupby
from urllib.parse import urlencode

from siem_detections import inventory_claims, latest_watch_inventory, watch_target


SCHEMA = """
CREATE TABLE IF NOT EXISTS siem_incident_reviews (
    device TEXT NOT NULL, day TEXT NOT NULL, severity TEXT NOT NULL,
    verdict TEXT NOT NULL, notes TEXT NOT NULL, PRIMARY KEY(device,day)
);
CREATE TABLE IF NOT EXISTS siem_audit (
    id INTEGER PRIMARY KEY, observed_at TEXT NOT NULL, action TEXT NOT NULL, details TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS siem_device_comments (
    mac TEXT PRIMARY KEY, comment TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS siem_manual_incidents (
    id INTEGER PRIMARY KEY, created_at TEXT NOT NULL, title TEXT NOT NULL, alerts TEXT NOT NULL
);
"""
INCIDENT_POLICY = (("incident_threshold", "Incident Threshold", 1, 1000, "3", "1"),
                   ("incident_window_minutes", "Incident Window (Minutes)", 1, 10080, "30", "1"))
ALERT_POLICY = (("baseline_days", "Baseline Days", 3, 28, "3", "1"),
                ("spike_factor", "Spike Multiplier", 1.01, 100, "3", "0.01"),
                ("spike_min", "Minimum Connections", 1, 100000, "20", "1"),
                ("cooldown_minutes", "Alert Cooldown Minutes", 0, 1440, "0", "1"))
POLICY = ALERT_POLICY + INCIDENT_POLICY
SEVERITIES = ("Low", "Medium", "High", "Critical")
DEFAULT_AUDIT_LIMIT = 1000
MAX_AUDIT_LIMIT = 100000


def audit(db, stamp, action, details):
    db.execute("INSERT INTO siem_audit(observed_at,action,details) VALUES (?,?,?)", (stamp, action, details))


def manual_alerts(raw, created):
    saved = json.loads(raw)
    if isinstance(saved, list):
        return saved, {str(alert[0]): created for alert in saved}
    return saved["alerts"], saved["added"]


def subject_mac(raw):
    message = "Enter a MAC address, such as 02:00:00:00:00:08."
    try:
        kind, mac = watch_target(raw)
    except ValueError:
        raise ValueError(message) from None
    if kind != "mac":
        raise ValueError(message)
    return mac


def incident_groups(db, device=None):
    settings = dict(db.execute("SELECT name,value FROM detection_settings"))
    threshold, minutes = (int(settings.get(name, default)) for name, _, _, _, default, _ in INCIDENT_POLICY)
    window = timedelta(minutes=minutes)
    events = db.execute("""WITH subjects AS (
        SELECT lower(trim(coalesce(nullif(device,''),subject))) AS address,
               id,observed_at,rule,device,subject,evidence FROM detection_alerts
    ) SELECT entity,id,observed_at,rule,device,subject,evidence FROM (
        SELECT CASE WHEN address LIKE 'mac:%' THEN substr(address,5) ELSE address END AS entity,
               id,observed_at,rule,device,subject,evidence FROM subjects
    ) WHERE (:device IS NULL OR entity=:device) ORDER BY entity,observed_at,id""", {"device": device})
    groups = []
    for key, series in groupby(events, key=lambda row: row[0]):
        try:
            if watch_target(key.removeprefix("mac:"))[0] != "mac":
                continue
        except ValueError:
            continue
        rows = [row[1:] for row in series]
        times = [datetime.fromisoformat(row[1]) for row in rows]
        first = 0
        spans = []
        for last, stamp in enumerate(times):
            while stamp - times[first] > window:
                first += 1
            if last - first + 1 >= threshold:
                if spans and first <= spans[-1][1]:
                    spans[-1] = (spans[-1][0], last)
                else:
                    spans.append((first, last))
        for first, last in spans:
            groups.append((key, rows[first:last + 1]))
    groups.sort(key=lambda group: (group[1][-1][1], group[1][-1][0]), reverse=True)
    return threshold, minutes, groups


def revise(db, action, fields, stamp, replaying=False):
    from siem_dashboard import VERDICTS, display_mac

    with db:
        if action == "rule-settings":
            options = []
            for name, label, low, high, _, step in POLICY:
                if name.startswith("incident_") and name not in fields:
                    continue  # Existing encrypted journals predate the incident controls.
                try:
                    value = float(fields.get(name, "")) if step != "1" else int(fields.get(name, ""))
                except ValueError:
                    raise ValueError(f"Enter a valid value for {label}.") from None
                if not low <= value <= high:
                    raise ValueError(f"Enter a value from {low} to {high} for {label}.")
                options.append((name, str(value)))
            db.executemany("""INSERT INTO detection_settings VALUES (?,?)
                              ON CONFLICT(name) DO UPDATE SET value=excluded.value""", options)
            audit(db, stamp, "Rule Settings Updated", ", ".join(f"{name.replace('_', ' ')} = {value}" for name, value in options))
        elif action in ("trust", "untrust"):
            mac = subject_mac(fields.get("mac", ""))
            if action == "trust":
                db.execute("INSERT OR IGNORE INTO approved_devices VALUES (?,?)", (mac, stamp))
            else:
                db.execute("DELETE FROM approved_devices WHERE mac=?", (mac,))
            audit(db, stamp, "Trusted Device Added" if action == "trust" else "Trusted Device Removed", display_mac(mac))
        elif action == "device-comment":
            mac = subject_mac(fields.get("mac", ""))
            comment = fields.get("comment", "").strip()
            if len(comment) > 160:
                raise ValueError("Keep the device comment to 160 characters.")
            if comment:
                db.execute("""INSERT INTO siem_device_comments VALUES (?,?)
                              ON CONFLICT(mac) DO UPDATE SET comment=excluded.comment""", (mac, comment))
            else:
                db.execute("DELETE FROM siem_device_comments WHERE mac=?", (mac,))
            audit(db, stamp, "Device Comment Updated" if comment else "Device Comment Cleared", display_mac(mac))
        elif action in ("create-incident", "edit-incident", "delete-incident"):
            incident_id = fields.get("incident_id", "")
            prior = None
            if action != "create-incident":
                prior = db.execute("SELECT created_at,title,alerts FROM siem_manual_incidents WHERE id=?",
                                   (incident_id,)).fetchone()
                if prior is None:
                    raise ValueError("This manual incident is no longer available.")
            if action == "delete-incident":
                if fields.get("confirmed") != "yes":
                    raise ValueError("Confirm before deleting this incident.")
                db.execute("DELETE FROM siem_manual_incidents WHERE id=?", (incident_id,))
                db.execute("DELETE FROM siem_incident_reviews WHERE device='manual' AND day=?", (str(int(incident_id)),))
                alerts, _ = manual_alerts(prior[2], prior[0])
                audit(db, stamp, "Manual Incident Deleted",
                      f"#{incident_id} · {prior[1]} · {len(alerts)} linked alerts")
                return
            title = fields.get("title", "").strip()
            selected = fields.get("alert_ids", [])
            if not title or len(title) > 100 or not selected:
                raise ValueError("Enter an incident title and select at least one alert.")
            ids = sorted({int(value) for value in selected if value.isascii() and value.isdecimal() and len(value) <= 18})
            if len(ids) != len(selected):
                raise ValueError("Select valid alerts.")
            existing, added = manual_alerts(prior[2], prior[0]) if prior else ([], {})
            alerts = {alert[0]: alert for alert in existing}
            missing = [identifier for identifier in ids if identifier not in alerts]
            alerts.update((row[0], row) for row in db.execute("""SELECT id,observed_at,rule,device,subject,evidence FROM detection_alerts
                WHERE id IN (SELECT value FROM json_each(?)) ORDER BY observed_at DESC,id DESC""",
                                (json.dumps(missing),)))
            if any(identifier not in alerts for identifier in ids):
                raise ValueError("An alert is no longer available. Reload the list and select again.")
            saved = json.dumps({"alerts": sorted((alerts[identifier] for identifier in ids),
                                                key=lambda row: (row[1], row[0]), reverse=True),
                                "added": {str(identifier): added.get(str(identifier), stamp) for identifier in ids}})
            if prior:
                db.execute("UPDATE siem_manual_incidents SET title=?,alerts=? WHERE id=?", (title, saved, incident_id))
                removed = len({alert[0] for alert in existing} - set(ids))
                changes = f" · {len(missing)} added, {removed} removed"
            else:
                incident_id = db.execute("INSERT INTO siem_manual_incidents(created_at,title,alerts) VALUES (?,?,?)",
                                         (stamp, title, saved)).lastrowid
                changes = ""
            audit_title = f'"{prior[1]}" → "{title}"' if prior and prior[1] != title else title
            audit(db, stamp, "Manual Incident Edited" if prior else "Manual Incident Created",
                  f"#{incident_id} · {audit_title} · {len(ids)} linked alert{'s' if len(ids) != 1 else ''}{changes}")
        elif action == "incident":
            key, day = fields.get("device", ""), fields.get("day", "")
            severity, verdict, notes = (fields.get(name, "") for name in ("severity", "verdict", "notes"))
            if (severity not in SEVERITIES or verdict not in ("unreviewed", "real", "false-alarm")
                    or len(notes) > 1500):
                raise ValueError("Check the incident date, verdict, severity, or notes.")
            if key == "manual":
                exists = db.execute("SELECT title FROM siem_manual_incidents WHERE id=?", (day,)).fetchone()
            elif day.startswith("alert:"):
                _, _, groups = incident_groups(db, key)
                exists = any(day == f"alert:{events[0][0]}" for _, events in groups)
            else:
                exists = date.fromisoformat(day).isoformat() == day and db.execute("""SELECT 1 FROM detection_alerts
                    WHERE coalesce(nullif(device,''),subject)=? AND substr(observed_at,1,10)=?""", (key, day)).fetchone()
            if not exists:
                raise ValueError("This incident is no longer available.")
            db.execute("""INSERT INTO siem_incident_reviews VALUES (?,?,?,?,?)
                          ON CONFLICT(device,day) DO UPDATE SET severity=excluded.severity,
                          verdict=excluded.verdict,notes=excluded.notes""", (key, day, severity, verdict, notes))
            label = f"Manual #{day} · {exists[0]}" if key == "manual" else f"{display_mac(key)} · {day}"
            audit(db, stamp, "Incident Reviewed", f"{label} · {severity} · {VERDICTS[verdict]}")
        elif action == "export":
            count, = db.execute("SELECT count(*) FROM detection_alerts").fetchone()
            audit(db, stamp, "Alerts Exported", f"{count} rows")
            if replaying:
                return
            rows = db.execute("""SELECT id,observed_at,rule,subject,device,verdict FROM detection_alerts
                                 ORDER BY id DESC""").fetchall()
            stream = io.StringIO(newline="")
            writer = csv.writer(stream)
            writer.writerow(("ID", "Time (UTC)", "Rule", "Subject", "Device", "Verdict"))
            for row in rows:
                writer.writerow("'" + value if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@"))
                                else value for value in row)
            return stream.getvalue()
        else:
            raise ValueError("Unknown dashboard action.")


def form(token, action, content):
    return (f'<form method="post" action="/history-workbench"><input type="hidden" name="token" value="{token}">'
            f'<input type="hidden" name="action" value="{action}">{content}</form>')


def device_comments(db):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='siem_device_comments'").fetchone():
        return {}
    return dict(db.execute("SELECT mac,comment FROM siem_device_comments"))


def comment_editor(token, mac, comment, route):
    return '<div class="device-comment-editor">' + form(token, "device-comment", (
        f'<input type="hidden" name="mac" value="{escape(mac, quote=True)}">'
        f'<input type="hidden" name="return_to" value="{route}">'
        f'<label>Device Comment<input name="comment" maxlength="160" value="{escape(comment or "", quote=True)}"></label>'
        '<button>Save Comment</button>')) + '</div>'


def incident_row(db, token, sealed, key, day, alerts, current_ips, comments, *, title=None, added=None,
                 legacy_day=None, controls=""):
    from siem_dashboard import VERDICTS, alert_evidence, cells, display_mac, local_time

    manual = added is not None
    first, last = min(event[1] for event in alerts), max(event[1] for event in alerts)
    review = db.execute("""SELECT severity,verdict,notes FROM siem_incident_reviews
        WHERE device=? AND day IN (?,?) ORDER BY (day=?) DESC LIMIT 1""", (key, day, legacy_day, day)).fetchone()
    if review:
        severity, verdict, notes = review
    else:
        severity = "High" if any(event[2] == "watchlist-hit" for event in alerts) else "Medium"
        verdict, notes = "unreviewed", ""
    def options(choices, current):
        return "".join(f'<option value="{value}"{" selected" if value == current else ""}>{label}</option>'
                       for value, label in choices)

    editor = (f'<input type="hidden" name="device" value="{escape(key,quote=True)}">'
              f'<input type="hidden" name="day" value="{escape(day,quote=True)}">'
              f'<label>Severity<select name="severity">{options(((s,s) for s in SEVERITIES),severity)}</select></label>'
              f'<label>Verdict<select name="verdict">{options(((v, label) for v, label in VERDICTS.items() if v),verdict)}</select></label>'
              f'<label>Notes<textarea name="notes" maxlength="1500">{escape(notes)}</textarea></label><button>Save Review</button>')
    details = []
    namespace = f"manual-{day}-" if manual else f"auto-{alerts[0][0]}-"
    evidence = alerts if manual else list(reversed(alerts[-10:]))
    for identifier, stamp, rule, device, subject, raw in evidence:
        label = f'#{identifier} · {rule.replace("-", " ").title()}'
        timing = f"Added {local_time(added[str(identifier)])}" if manual else f"Observed {local_time(stamp)}"
        details.append(f'<li><div class="incident-evidence-label"><strong>{escape(label)}</strong>'
                       f'<span>{escape(timing)}</span></div>' + alert_evidence(
            db, identifier, rule, stamp, device, subject, raw, current_ips, comments, namespace=namespace) + "</li>")
    link = "/history-alerts"
    if not manual:
        try:
            kind, target = watch_target(key)
            link += "?" + urlencode({kind: target})
        except ValueError:
            pass
    detail = (f'<details class="incident-review"><summary>Preview</summary><ul class="incident-evidence">{"".join(details)}</ul>'
              f'<a class="refresh" href="{escape(link,quote=True)}">Open Alert Evidence</a>'
              + (form(token, "incident", editor) if sealed else f'<p>{escape(notes)}</p>') + controls + "</details>")
    return "<tr>" + cells((title or display_mac(key), "Manual" if manual else "Automatic",
                           local_time(first), local_time(last), len(alerts), severity, VERDICTS[verdict])) + f"<td>{detail}</td></tr>"


def manual_incidents(db, token, sealed, current_ips, comments):
    from siem_dashboard import display_mac, local_time

    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='siem_manual_incidents'").fetchone():
        return [], ""
    labels = {}
    if sealed:
        for identifier, observed, rule, device, subject, ip in db.execute("""SELECT id,observed_at,rule,device,subject,
            json_extract(evidence,'$.ip')
            FROM detection_alerts ORDER BY observed_at DESC,id DESC"""):
            label = f'#{identifier} · {rule.replace("-", " ").title()} · {local_time(observed)} · {display_mac(device or subject)}'
            if device and subject and subject not in (device, f"mac:{device}"):
                label += f" · {subject}"
            if ip and ip != subject:
                label += f" · {ip}"
            labels[identifier] = label

    def picker_form(summary, action, button, title="", incident_id=None, alerts=()):
        selected = {alert[0] for alert in alerts}
        choices = {**labels, **{identifier: f"#{identifier} · {rule.replace('-', ' ').title()} · Saved Evidence"
                               for identifier, _, rule, *_ in alerts if identifier not in labels}}
        inputs = "".join(f'<label><input type="checkbox" name="alert_ids" value="{identifier}"'
                         f'{" checked" if identifier in selected else ""}>{escape(label)}</label>'
                         for identifier, label in choices.items())
        hidden = f'<input type="hidden" name="incident_id" value="{incident_id}">' if incident_id is not None else ""
        content = (hidden + f'<label>Incident Name<input name="title" maxlength="100" value="{escape(title, quote=True)}" required></label>'
                   f'<label><input type="checkbox" data-select-incident-alerts{" checked" if choices and len(choices) == len(selected) else ""}> Select All Alerts</label>'
                   f'<div class="incident-choices">{inputs}</div><button>{button}</button>')
        return (f'<details class="incident-picker"><summary>{summary}</summary>'
                + (form(token, action, content) if choices else "<p>No alerts are available yet.</p>") + '</details>')

    rows = []
    for incident_id, created, title, raw in db.execute(
        "SELECT id,created_at,title,alerts FROM siem_manual_incidents ORDER BY id DESC"
    ):
        alerts, added = manual_alerts(raw, created)
        controls = ""
        if sealed:
            controls = picker_form("Edit Incident Alerts", "edit-incident", "Save Incident", title, incident_id, alerts)
            delete = (f'<input type="hidden" name="incident_id" value="{incident_id}">'
                      '<label><input type="checkbox" name="confirmed" value="yes" required> Yes, delete this incident</label>'
                      '<button class="subtle">Delete Incident</button>')
            controls += '<details><summary>Delete Incident</summary>' + form(token, "delete-incident", delete) + '</details>'
        rows.append(incident_row(db, token, sealed, "manual", str(incident_id), alerts, current_ips, comments,
                                 title=title, added=added, controls=controls))
    picker = picker_form("Create Manual Incident", "create-incident", "Create Incident") if sealed else ""
    return rows, picker


def timeline(db, query, token, sealed):
    from siem_dashboard import address_history_html, cells, connection_owners, display_mac, field, local_time, table
    from siem_re550 import timeline_panel

    raw = field(query, "mac")
    tools = ('<form method="get" action="/history-timeline" data-update="filter"><label>MAC Address'
             f'<input name="mac" required value="{escape(raw, quote=True)}"></label><button>View Timeline</button></form>')
    if not raw:
        return tools, ""
    mac = subject_mac(raw)
    re550 = timeline_panel(db, mac)
    first, last, count = db.execute("SELECT min(observed_at),max(observed_at),count(*) FROM history_devices WHERE mac=?", (mac,)).fetchone()
    if not count and not re550:
        return tools, '<p class="scope-note">No observations for this MAC in retained history.</p>'
    activity = db.execute("""SELECT observed_at,name,ip,online FROM history_devices WHERE mac=?
                              ORDER BY poll_id DESC LIMIT 40""", (mac,)).fetchall()
    recent = db.execute(f"""SELECT c.id,c.observed_at,c.source_ip,c.destination_ip,c.destination_port,c.protocol,c.state
        FROM history_connections c
        WHERE ? IN ({connection_owners(db)})
        ORDER BY c.observed_at DESC,c.id DESC LIMIT 30""", (mac,)).fetchall()
    alerts = db.execute("""SELECT id,observed_at,rule,verdict FROM detection_alerts
                           WHERE device=? OR subject IN (?,?) ORDER BY id DESC LIMIT 30""", (mac, mac, "mac:"+mac)).fetchall()
    headline = table(display_mac(mac), "Retained gateway observations.", ("First Seen", "Last Seen", "Observations"),
                     ["<tr>"+cells((local_time(first),local_time(last),count))+"</tr>"], "") if count else ""
    comment = device_comments(db).get(mac)
    if sealed:
        headline += f'<section class="timeline-addresses">{comment_editor(token, mac, comment, "history-timeline")}</section>'
    addresses = address_history_html(db,[mac],{})
    views = [
        table("Device Observations", "Latest 40 snapshots for this MAC.", ("Observed", "Name", "IP", "Status"),
              ["<tr>"+cells((local_time(t),name,ip,"Online" if on else "Offline"))+"</tr>" for t,name,ip,on in activity], "No observations."),
        table("Related Connections", "Latest 30 matches from gateway polls and RE550 observations. Check shared IP claims in Connection Search.",
              ("Observed","Source","Destination","Port","Protocol","State"),
              ["<tr>"+cells((local_time(t),*rest))+"</tr>" for _,t,*rest in recent], "No related connections."),
        table("Related Alerts", "Latest 30 alerts indexed to this MAC.", ("Alert","Observed","Rule","Verdict"),
              ["<tr>"+cells((i,local_time(t),rule.replace("-"," ").title(),(v or "Unreviewed").replace("-"," ").title()))+"</tr>" for i,t,rule,v in alerts], "No alerts."),
    ]
    return tools, headline + re550 + (f'<section class="timeline-addresses">{addresses}</section>' if addresses else "") + "".join(views)


def source_health(db):
    from siem_dashboard import cells, local_time, table

    feeds = {"devices": ("Device List", "Devices and addresses reported by the gateway."),
             "connections": ("Connection Table", "Observed NAT connections at each poll."),
             "firewall": ("Firewall Log", "Events the gateway logged."),
             "firewall_status": ("Firewall Status", "Reported firewall feature settings."),
             "firewall_advanced": ("Advanced Firewall", "Reported advanced settings. Requires gateway access.")}
    rows = []
    for feed, (label, scope) in feeds.items():
        latest = db.execute("SELECT observed_at,status,reason FROM history_reads WHERE feed=? ORDER BY poll_id DESC LIMIT 1", (feed,)).fetchone()
        success, = db.execute("SELECT max(observed_at) FROM history_reads WHERE feed=? AND status='ok'", (feed,)).fetchone()
        stamp, state, reason = latest or (None, "waiting", None)
        tone, caption = {"ok": ("healthy", "Healthy"), "gap": ("gap", "Read Gap")}.get(state, ("waiting", "Waiting"))
        badge = f'<td><span class="feed-status feed-{tone}">{caption}</span></td>'
        rows.append("<tr>"+cells((label, scope))+badge+cells((local_time(stamp),local_time(success),reason))+"</tr>")
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='re550_reads'").fetchone():
        latest = db.execute("SELECT observed_at,status FROM re550_reads ORDER BY id DESC LIMIT 1").fetchone()
        success, = db.execute("SELECT max(observed_at) FROM re550_reads WHERE status='ok'").fetchone()
        stamp, state = latest or (None, "waiting")
        tone, caption = {"ok": ("healthy", "Observed"), "gap": ("gap", "Unavailable")}.get(state, ("waiting", "Waiting"))
        badge = f'<td><span class="feed-status feed-{tone}">{caption}</span></td>'
        rows.append("<tr>" + cells(("TP-Link RE550", "Clients displayed by the extender.")) + badge
                    + cells((local_time(stamp), local_time(success), None)) + "</tr>")
    gaps = db.execute("""SELECT observed_at,feed,reason FROM history_reads
                          WHERE status='gap' ORDER BY poll_id DESC,observed_at DESC LIMIT 50""").fetchall()
    return (table("Gateway Sources", "A gap means the gateway read failed or was backed off.",
                  ("Source","Coverage","Status","Last Attempt","Last Success","Latest Detail"),rows,"No sources.")
            + table("Recent Gaps", "Most recent 50 failed or skipped reads.", ("Observed","Feed","Reason"),
                    ["<tr>"+cells((local_time(t),feeds.get(feed,(feed,""))[0],why))+"</tr>" for t,feed,why in gaps], "No gaps recorded."))


def overview(db):
    end = datetime.now(timezone.utc)
    start = end.replace(minute=0, second=0, microsecond=0) - timedelta(hours=23)
    first_hour = int(start.timestamp()) // 3600
    bound = start.isoformat()
    hours = range(first_hour, first_hour + 24)
    charts = (
        ("Connections", "Peak connection-table count per hour", "connections", """
            SELECT unixepoch(observed_at)/3600,max(row_count) FROM history_reads
            WHERE observed_at>=? AND feed='connections' AND status='ok' AND row_count IS NOT NULL GROUP BY 1"""),
        ("Firewall Events", "Logged events per hour", "firewall", """
            SELECT unixepoch(event_at)/3600,count(*) FROM firewall_events WHERE event_at>=? GROUP BY 1"""),
        ("Alerts", "Detections recorded per hour", "alerts", """
            SELECT unixepoch(observed_at)/3600,count(*) FROM detection_alerts WHERE observed_at>=? GROUP BY 1"""),
    )
    alert_count, = db.execute("SELECT count(*) FROM detection_alerts WHERE observed_at>=?", (bound,)).fetchone()
    event_count, = db.execute("SELECT count(*) FROM firewall_events WHERE event_at>=?", (bound,)).fetchone()
    online, = db.execute("""SELECT sum(online) FROM history_devices WHERE poll_id=(
        SELECT max(poll_id) FROM history_reads WHERE feed='devices' AND status='ok')""").fetchone()
    current_connections = db.execute("""SELECT row_count FROM history_reads
        WHERE feed='connections' AND status='ok' ORDER BY poll_id DESC LIMIT 1""").fetchone()
    cards = (("Devices Online", online, "Latest successful device read", "history-devices"),
             ("Connections", current_connections[0] if current_connections else None, "Latest successful NAT read", "history-connections"),
             ("Firewall Events", event_count, "Displayed hours", "firewall"),
             ("Alerts", alert_count, "Displayed hours", "history-alerts"))
    stats = "".join(f'<a class="overview-stat" href="/{route}"><span>{label}</span>'
                    f'<strong>{f"{value:,}" if value is not None else "—"}</strong><small>{context}</small></a>'
                    for label,value,context,route in cards)
    panels = []
    for title, caption, tone, sql in charts:
        values = dict(db.execute(sql, (bound,)))
        peak = max(1, max(values.values(), default=0))
        bars = []
        for hour in hours:
            value = values.get(hour)
            height = 100 * (value or 0) / peak
            stamp = datetime.fromtimestamp(hour * 3600, timezone.utc).astimezone().strftime("%b %d, %H:%M %Z")
            shown = f"{value:,}" if value is not None else "No count recorded"
            label = escape(f"{stamp} · {shown}", quote=True)
            bars.append(f'<button type="button" class="overview-bar{"" if value is not None else " no-sample"}" '
                        f'title="{label}" aria-label="{label}" data-chart-point="{label}">'
                        f'<span style="--bar-height:{height:.2f}%"></span></button>')
        ticks = [datetime.fromtimestamp(hour * 3600, timezone.utc).astimezone().strftime("%H:%M")
                 for hour in (first_hour, first_hour + 12, first_hour + 23)]
        axis = "".join(f"<span>{value}</span>" for value in ticks)
        panels.append(f'<section class="overview-chart chart-{tone}"><h2>{title}</h2><p>{caption}</p>'
                      f'<div class="overview-bars" role="group" aria-label="{title} by hour">{"".join(bars)}</div>'
                      f'<div class="overview-axis">{axis}</div><p class="overview-point" aria-live="polite">'
                      'Select a bar for its count.</p></section>')
    return (f'<div class="overview-stats">{stats}</div><div class="overview-heading"><h2>Activity by Hour</h2>'
            '<a class="refresh" href="/history-sources">Source Health</a></div>'
            f'<div class="overview-charts">{"".join(panels)}</div>')


def trusted_inventory(db):
    """Resolve unique online addresses from the latest successful device read."""
    from siem_dashboard import preferred_ip

    latest = db.execute("""SELECT poll_id,status FROM history_reads
                           WHERE feed='devices' ORDER BY poll_id DESC LIMIT 1""").fetchone()
    observed = db.execute("""SELECT max(poll_id) FROM history_reads WHERE feed='devices' AND status='ok'""").fetchone()[0]
    fresh = latest == (observed, "ok")
    addresses = {}
    for mac, ip in db.execute("SELECT mac,ip FROM history_device_addresses WHERE poll_id=?", (observed,)):
        addresses.setdefault(mac, []).append(ip)
    devices = [(mac, name, ip, online, addresses.get(mac, ())) for mac, name, ip, online in
               db.execute("SELECT mac,name,ip,online FROM history_devices WHERE poll_id=?", (observed,))]
    unique = {}
    ambiguous = set()
    for ip, owners in inventory_claims(devices).items():
        if len(owners) == 1:
            unique.setdefault(owners[0][0], []).append(ip)
        else:
            ambiguous.update(mac for mac, _ in owners)
    current = {mac: preferred_ip(sorted(ips)) for mac, ips in unique.items()}
    return fresh, current, ambiguous


def config_history(db):
    from siem_dashboard import cells, local_time, table
    from siem_firewall import CONFIG_LABELS

    rows = []
    for feed, at, old, new in db.execute("""WITH history AS (
        SELECT feed,collected_at,payload,lag(payload) OVER (PARTITION BY feed ORDER BY poll_id) AS prior
        FROM firewall_config_samples)
        SELECT feed,collected_at,prior,payload FROM history
        WHERE prior IS NOT NULL AND prior<>payload ORDER BY collected_at DESC LIMIT 100"""):
        before, after = json.loads(old), json.loads(new)
        for key in sorted(set(before) | set(after)):
            if before.get(key) != after.get(key):
                def label(value):
                    return "Enabled" if value is True else "Disabled" if value is False else value
                rows.append("<tr>"+cells((local_time(at),CONFIG_LABELS.get(feed,{}).get(key,key),
                                          label(before.get(key)),label(after.get(key))))+"</tr>")
    return table("Firewall Configuration History", "Changes between successful gateway reads.",
                 ("Observed","Setting","Previous","Current"),rows,"No changes found in retained configuration reads.")


def workspace_view(db, route, query, token, sealed, page, audit_limit):
    from siem_dashboard import cells, detail_dialog, display_mac, evidence_facts, local_time, page_bounds, pager
    from siem_dashboard import re550_available, table

    if route == "history-overview":
        return "", overview(db)
    if route == "history-timeline":
        return timeline(db, query, token, sealed)
    if route == "history-sources":
        return "", source_health(db)
    if route == "history-audit":
        audit_filter = "FROM siem_audit WHERE action NOT IN ('Gateway Sign-In Attempted','Gateway Polling Failed')"
        counted = f"FROM (SELECT 1 {audit_filter} LIMIT :audit_limit)"
        page, last_page, bounds = page_bounds(db, counted, {"audit_limit": audit_limit}, page)
        bounds["limit"] = min(bounds["limit"], audit_limit - bounds["offset"])
        rows = db.execute("""SELECT observed_at,
            CASE WHEN action IN ('Gateway Access Verified','Gateway Access Unverified')
                THEN 'Gateway Sign-In Attempt' ELSE action END,
            CASE action WHEN 'Gateway Access Verified' THEN 'Verified'
                WHEN 'Gateway Access Unverified' THEN 'Unverified' ELSE details END
            """ + audit_filter + " ORDER BY observed_at DESC,id DESC LIMIT :limit OFFSET :offset", bounds).fetchall()
        export = form(token, "export", "<button>Export Alerts CSV</button>") if sealed else ""
        description = f"Up to {audit_limit:,} recent user actions, newest first."
        if sealed:
            description += " CSV exports contain readable data."
        activity = table("Activity", description, ("Time", "Action", "Details"),
                         ["<tr>" + cells((local_time(t), a, d)) + "</tr>" for t, a, d in rows], "No actions recorded yet.")
        return export, activity + pager(route, {}, page, last_page)
    if route == "history-rules":
        values = dict(db.execute("SELECT name,value FROM detection_settings"))
        cards = []
        for title, description, policy in (
            ("Alert Rules", "Set when connection spikes fire and how soon closed alerts can reopen.", ALERT_POLICY),
            ("Incident Rule", "Group alerts from the same device once they meet this threshold.", INCIDENT_POLICY),
        ):
            inputs = "".join(
                f'<label>{label}<input type="number" name="{name}" '
                f'value="{escape(values.get(name, default), quote=True)}" min="{low}" max="{high}" step="{step}" required></label>'
                for name, label, low, high, default, step in policy
            )
            cards.append(f'<fieldset class="rule-card"><legend>{title}</legend><p>{description}</p>'
                         f'<div class="rule-fields">{inputs}</div></fieldset>')
        settings = '<div class="rule-cards">' + "".join(cards) + '</div>'
        if sealed:
            settings = form(token, "rule-settings", settings + '<div class="rule-actions">'
                            '<button>Save Rule Settings</button></div>')
        definitions = evidence_facts((
            ("Baseline Days", "How many days of past observations a device needs before spike checks start. Its baseline is its typical connection count."),
            ("Spike Multiplier", "How many times the baseline the current count must exceed. A multiplier of 3 and a baseline of 10 means more than 30 connections."),
            ("Minimum Connections", "The count must also reach this floor. This keeps a small jump on a quiet device from triggering an alert."),
            ("Alert Cooldown Minutes", "How long after an alert closes before the same rule can open another alert for that device or watched IP. Zero disables the cooldown."),
            ("Incident Threshold", "How many alerts must name the same device before they can become an incident."),
            ("Incident Window", "How many minutes those alerts can span. Alerts are still visible on All Alerts."),
        ))
        help_button = '<button class="subtle" type="button" data-dialog="rule-settings-help" aria-haspopup="dialog">Help</button>'
        help_dialog = detail_dialog("rule-settings-help", "Detection Settings Help", definitions,
                                    "<p>With a baseline of 10, a multiplier of 3, and a minimum of 40, "
                                    "a count of 35 would stay below the minimum. A count of 40 would meet both conditions.</p>",
                                    secondary_heading="Spike Example")
        options_panel = (f'<section class="rule-settings-panel"><div class="rule-settings-heading">'
                         f'<h2>Detection Rules</h2>{help_button}</div>{settings}'
                         '<p><a class="refresh" href="/history-alerts">Manage Watchlist</a></p>'
                         f'{help_dialog}</section>')
        explanation = ('<p class="scope-note">New Device fires when a complete poll finds an online MAC outside Trusted Devices. '
                       'Watchlist Hit matches connections from a complete poll against the watchlist. Connection Spike compares a device '
                       'to its own baseline. Cooldown suppresses new episodes for the same rule and subject after one closes.</p>')
        return "", options_panel + explanation
    if route == "history-trusted":
        trust = form(token,"trust",'<label>MAC Address<input name="mac" required></label><button>Trust Device</button>') if sealed else ""
        rows = []
        comments = device_comments(db)
        fresh, current, ambiguous = trusted_inventory(db)
        for mac, stamp, name in db.execute("""SELECT a.mac,a.approved_at,
            (SELECT d.name FROM history_devices d WHERE d.mac=a.mac AND nullif(trim(d.name),'') IS NOT NULL
             ORDER BY d.poll_id DESC LIMIT 1)
            FROM approved_devices a ORDER BY a.approved_at DESC LIMIT 100"""):
            remove = form(token,"untrust",f'<input type="hidden" name="mac" value="{escape(mac,quote=True)}"><button class="subtle">Remove Trust</button>') if sealed else ""
            ip = current.get(mac)
            if re550_available(db) and (not ip or not name):
                extender = db.execute("""SELECT c.name,c.ip,c.read_id=(SELECT max(id) FROM re550_reads)
                    FROM re550_clients c WHERE c.mac=? ORDER BY c.read_id DESC LIMIT 1""", (mac,)).fetchone()
                if extender:
                    name = name or extender[0]
                    if not ip and extender[1]:
                        ip = extender[1] if extender[2] else extender[1] + " (Last known)"
            if ip and not fresh:
                ip = ip.removesuffix(" (Last known)") + " (Last known)"
            if not ip:
                ip = "Ambiguous" if mac in ambiguous else "Not reported"
            comment = comments.get(mac)
            editor = (f'<details><summary>Edit Comment</summary>{comment_editor(token, mac, comment, "history-trusted")}</details>'
                      if sealed else "")
            rows.append("<tr>"+cells((display_mac(mac),name,ip,local_time(stamp)))+
                        f"<td>{escape(comment or '—')}{editor}</td><td>{remove}</td></tr>")
        return "", table(
            "Trusted Devices","The first complete poll initializes this list from online devices. After that, you control who is trusted.",
            ("MAC","Device Name","Current IP","Approved","Device Comment","Action"),rows,"No trusted devices.",trust)

    rows = []
    current_ips = {}
    _, devices = latest_watch_inventory(db)
    for ip, owners in inventory_claims(devices).items():
        if len(owners) == 1:
            current_ips.setdefault(owners[0][0], []).append(ip)
    threshold, minutes, groups = incident_groups(db)
    comments = device_comments(db)
    days = Counter((key, events[0][1][:10]) for key, events in groups)
    manual_rows, picker = manual_incidents(db, token, sealed, current_ips, comments)
    for key, events in groups[:75]:
        day = f"alert:{events[0][0]}"
        first = events[0][1]
        legacy_day = first[:10] if days[key, first[:10]] == 1 else None
        rows.append(incident_row(db, token, sealed, key, day, events, current_ips, comments, legacy_day=legacy_day))
    note = f"Incident Threshold: {threshold} alert{'s' if threshold != 1 else ''} from the same device within {minutes} minute{'s' if minutes != 1 else ''}."
    settings_link = '<p><a class="refresh" href="/history-rules">Edit Incident Threshold</a></p>'
    return settings_link, table("Incidents", note,
                                ("Incident", "Type", "First Alert", "Latest Alert", "Alerts", "Severity", "Verdict", "Details"),
                                manual_rows + rows, "No incidents yet.", picker)
