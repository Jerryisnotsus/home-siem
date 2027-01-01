"""Read only the authenticated RE550 client table in its own desktop window."""

from datetime import datetime, timedelta, timezone
from html import escape
import ipaddress
import json
from re import fullmatch
import sqlite3
from threading import Event, Lock, Thread


SCHEMA = """
CREATE TABLE IF NOT EXISTS re550_reads (
    id INTEGER PRIMARY KEY, observed_at TEXT NOT NULL, status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS re550_clients (
    read_id INTEGER REFERENCES re550_reads(id) ON DELETE CASCADE,
    mac TEXT NOT NULL, name TEXT, ip TEXT, PRIMARY KEY(read_id,mac)
);
CREATE INDEX IF NOT EXISTS re550_reads_time ON re550_reads(observed_at DESC,id DESC);
"""

READ_CLIENTS = """(expectedOrigin => {
    if (location.origin !== expectedOrigin) return null;
    const grid = document.getElementById('connected-clients-grid');
    if (!grid || !grid.getClientRects().length) return null;
    const rows = [...grid.querySelectorAll('tr[id^="connected-clients-grid_tr_"]')];
    if (!rows.length) return null;
    return rows.map(row => {
        const field = name => row.querySelector('.grid-content-td-' + name + ' .td-content')?.textContent.trim() || '';
        return [field('mac'),field('deviceName'),field('ip')];
    });
})"""


def extender_ipv4(value):
    try:
        address = ipaddress.IPv4Address(value.strip())
    except ValueError:
        raise ValueError("Enter the RE550's local IPv4 address.") from None
    if not (address.packed[0] == 10
            or address.packed[0] == 172 and 16 <= address.packed[1] <= 31
            or address.packed[:2] == bytes((192, 168))):
        raise ValueError("Enter a private LAN address for the RE550.")
    return str(address)


def parse_clients(rows):
    if not isinstance(rows, list) or not 0 < len(rows) <= 256:
        return None
    parsed = {}
    for row in rows:
        if not isinstance(row, list) or len(row) != 3 or not all(isinstance(value, str) for value in row):
            return None
        mac, name, ip = row
        mac = mac.lower().replace("-", "").replace(":", "")
        if not fullmatch(r"[0-9a-f]{12}", mac) or mac in parsed:
            return None
        try:
            address = str(ipaddress.ip_address(ip)) if ip else None
        except ValueError:
            return None
        parsed[mac] = (name[:150] or None, address)
    return [(mac, *parsed[mac]) for mac in sorted(parsed)]


def save_read(db, stamp, rows):
    cutoff = (datetime.fromisoformat(stamp) - timedelta(days=30)).isoformat()
    with db:
        cursor = db.execute("INSERT INTO re550_reads(observed_at,status) VALUES (?,?)",
                            (stamp, "ok" if rows is not None else "gap"))
        if rows is not None:
            db.executemany("INSERT INTO re550_clients VALUES (?,?,?,?)",
                           ((cursor.lastrowid, *row) for row in rows))
        db.execute("DELETE FROM re550_reads WHERE observed_at<?", (cutoff,))


class Collector:
    def __init__(self, vault, webview):
        self.vault, self.webview = vault, webview
        self.lock = Lock()
        self.window = self.worker = self.stop = None
        self.origin = None

    def open(self, address):
        origin = f"http://{extender_ipv4(address)}"
        with self.lock:
            if self.window is not None:
                if self.origin != origin:
                    raise ValueError("Close the current RE550 window before changing the address.")
                self.window.show()
                return
            self.stop = Event()
            self.origin = origin
            self.window = self.webview.create_window("TP-Link RE550 · Client Source", origin + "/", width=1050, height=760,
                                                     text_select=True)
            window, stop = self.window, self.stop
            window.events.closed += lambda: self.closed(window, stop)
            self.worker = Thread(target=self.collect, args=(window, stop, origin), daemon=True)
            self.worker.start()

    def closed(self, window, stop):
        stop.set()
        with self.lock:
            if self.window is window:
                self.window = None
        try:
            self.record(None)
        except (OSError, sqlite3.Error):
            pass

    def close(self):
        with self.lock:
            if self.stop is not None:
                self.stop.set()
            window = self.window
        if window is not None:
            try:
                window.destroy()
            except Exception:
                pass

    def record(self, rows):
        stamp = datetime.now(timezone.utc).isoformat()
        data = b"J" + json.dumps(["re550-clients", [stamp, rows]]).encode()
        with self.vault.connect() as db, db:
            self.vault.write(db, data)

    def collect(self, window, stop, origin):
        script = f"{READ_CLIENTS}({json.dumps(origin)})"
        prior = object()
        interval = 5
        while not stop.wait(interval):
            try:
                rows = parse_clients(window.evaluate_js(script)) if window.events.loaded.is_set() else None
                if not stop.is_set() and rows != prior:
                    self.record(rows)
                    prior = rows
                interval = 5 if rows is None else 30
            except Exception:
                interval = 5


def client_view(db, token, can_connect, address=""):
    from siem_dashboard import cells, display_mac, local_time, table
    from siem_workbench import device_comments

    if can_connect:
        action = ('<form method="post" action="/re550-connect"><input type="hidden" name="token" value="' + token +
                  '"><label>Extender IPv4 Address <input name="address" placeholder="e.g. 192.168.0.20" '
                  f'value="{escape(address, quote=True)}" required></label><button>Connect RE550</button></form>')
    else:
        action = ""
    latest = db.execute("SELECT observed_at,status FROM re550_reads ORDER BY id DESC LIMIT 1").fetchone()
    success = db.execute("SELECT id,observed_at FROM re550_reads WHERE status='ok' ORDER BY id DESC LIMIT 1").fetchone()
    rows = []
    comments = device_comments(db)
    if success:
        for mac, name, ip in db.execute("SELECT mac,name,ip FROM re550_clients WHERE read_id=? ORDER BY name,mac", (success[0],)):
            rows.append("<tr>" + cells((display_mac(mac),name,ip,comments.get(mac),local_time(success[1]))) + "</tr>")
    state = {"ok":"Client list observed","gap":"Client list unavailable"}.get(latest[1], "Waiting") if latest else "Waiting"
    note = state + ". The SIEM records changes visible in the signed-in RE550 client table."
    return action, table("TP-Link RE550 Clients", note, ("MAC","Device Name","IP Address","Device Comment","Observed"), rows,
                         "Connect the RE550 and open Network Map → Clients in its local window.")


def timeline_panel(db, mac):
    from siem_dashboard import cells, local_time, table

    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='re550_clients'").fetchone():
        return ""
    observations = db.execute("""SELECT r.observed_at,c.name,c.ip
        FROM re550_clients c JOIN re550_reads r ON r.id=c.read_id
        WHERE c.mac=? ORDER BY c.read_id DESC LIMIT 40""", (mac,)).fetchall()
    if not observations:
        return ""
    rows = ["<tr>" + cells((local_time(stamp), name, ip)) + "</tr>" for stamp, name, ip in observations]
    return table("TP-Link RE550 Observations", "Latest saved observations from the extender.",
                 ("Observed", "Device Name", "IP Address"), rows, "")
