"""Local onboarding, administration and access control for the dashboard."""

import asyncio
from contextlib import closing
from hmac import compare_digest
from html import escape
from http.cookies import CookieError, SimpleCookie
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
from threading import Event, Lock, RLock, Thread
from time import monotonic
from types import SimpleNamespace
from urllib.parse import parse_qs

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from siem_history import DashboardPoller, GatewayReader, init_history, poll_lock
from siem_sealed import LockedError, UnlockedHistory, Vault, create_vault, seed_image


COOKIE = "home_siem_session"
SESSION_SECONDS = 8 * 3600
PRIVATE_NETWORKS = tuple(ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def gateway_address(value):
    try:
        address = ipaddress.IPv4Address(value.strip())
    except ValueError:
        raise ValueError("Enter the gateway's local IPv4 address.") from None
    if not any(address in network for network in PRIVATE_NETWORKS):
        raise ValueError("Enter a private LAN address for the gateway.")
    return str(address)


async def test_gateway(host, code):
    reader = GatewayReader(host, code)
    readings = {}
    try:
        for feed in ("devices", "connections", "firewall"):
            try:
                rows = await asyncio.wait_for(getattr(reader, feed)(), 12)
                if rows is None or (not rows and feed != "firewall"):
                    raise ValueError
                readings[feed] = len(rows)
            except Exception:
                readings[feed] = None
    finally:
        try:
            await reader.close()
        except Exception:
            # Report collection outcomes without exposing the gateway response.
            pass
    if any(value is None for value in readings.values()):
        missing = ", ".join(feed for feed, value in readings.items() if value is None)
        raise ValueError(f"Could not read {missing}. Check the address, BGW320 firmware, and Device Access Code.")
    return readings


async def verify_gateway_code(host, code):
    reader = GatewayReader(host, code)
    try:
        rows = await asyncio.wait_for(reader.connections(), 20)
        if not rows:
            raise ValueError
    except Exception:
        raise ValueError("Could not verify the Device Access Code. Check the code and gateway connection.") from None
    finally:
        try:
            await reader.close()
        except Exception:
            pass


def usb_directory(value):
    directory = Path(value.strip())
    if os.name != "nt" or not directory.is_absolute() or not directory.is_dir():
        raise ValueError("Enter the full path to a folder on a connected Windows USB drive.")
    directory = directory.resolve(strict=True)
    from ctypes import c_wchar_p, windll
    if windll.kernel32.GetDriveTypeW(c_wchar_p(directory.anchor)) != 2:
        raise ValueError("Choose a drive Windows identifies as removable.")
    return directory


def usb_key_file(value):
    path = Path(value.strip()).resolve(strict=True)
    usb_directory(str(path.parent))
    if not path.is_file():
        raise ValueError("Choose a USB key file.")
    return path


def choose_usb_path(*, key_file=False):
    if os.name != "nt":
        raise ValueError("Enter the USB path manually on this platform.")
    try:
        import tkinter as tk
        from tkinter.filedialog import askdirectory, askopenfilename
    except ImportError:
        raise ValueError("The Windows picker is unavailable. Enter the USB path manually.") from None
    try:
        window = tk.Tk()
        try:
            window.withdraw()
            window.attributes("-topmost", True)
            if key_file:
                selected = askopenfilename(parent=window, title="Choose your Home SIEM USB key",
                                           filetypes=(("PEM key files", "*.pem"), ("All files", "*.*")))
            else:
                selected = askdirectory(parent=window, title="Choose a folder on your USB drive", mustexist=True)
        finally:
            window.destroy()
    except tk.TclError:
        raise ValueError("Could not open the Windows picker. Enter the USB path manually.") from None
    if not selected:
        return ""
    return str(usb_key_file(selected) if key_file else usb_directory(selected))


def choose_usb_folder():
    return choose_usb_path()


def setup_field(name, title, hint, attributes="", *, detail=None):
    example = escape(hint, quote=True)
    description = escape(detail or hint, quote=True)
    return (f'<label>{title}<input name="{name}" placeholder="{example}" '
            f'aria-description="{description}" title="{description}" {attributes}></label>')


def password_field(name, title, *, new=False):
    autocomplete = "new-password" if new else "off"
    hints = {
        "password": "At least 12 characters" if new else "Your SIEM password",
        "code": "Device Access Code from your gateway",
        "passphrase": "Your existing vault passphrase",
    }
    return setup_field(name, title, hints[name],
                       f'type="password" maxlength="256" autocomplete="{autocomplete}" required')


def key_bytes(private):
    return private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())


class LocalSetup:
    def __init__(self, root, database, vault_path, key_path, args):
        self.root, self.database = root, database
        self.config = root / "siem-local.json"
        self.args = args
        self.vault_path, self.key_path = vault_path, key_path
        self.lock, self.auth_lock = RLock(), Lock()
        self.picker_lock = Lock()
        self.hasher = PasswordHasher()
        self.csrf = secrets.token_urlsafe(32)
        self.sessions = {}
        self.gateway_access = set()
        self.next_login = 0.0
        self.failures = 0
        self.history = self.poller = self.worker = self.stop = None
        self.re550_factory = self.re550 = None
        if self.config.exists():
            self.settings = json.loads(self.config.read_text(encoding="utf-8"))
            if not isinstance(self.settings, dict) or self.settings.get("stage") not in ("gateway", "encryption", "done"):
                raise ValueError("Local SIEM setup configuration is unreadable.")
        else:
            self.settings = {}
        if self.settings.get("source") == "demo":
            self.save(source="gateway", gateway=self.settings.get("gateway", self.args.gateway))
        if self.settings.get("stage") == "done" and not self.settings.get("pending"):
            self.activate()

    def save(self, **changes):
        settings = {**self.settings, **changes}
        temporary = self.config.with_suffix(".json.tmp")
        with temporary.open("w", encoding="utf-8") as stream:
            json.dump(settings, stream, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(self.config)
        self.settings = settings

    def close(self):
        self.close_re550()
        if self.poller is not None:
            self.poller.close()
        if self.worker is not None:
            self.stop.set()
            self.worker.join()
        if self.history is not None:
            self.history.close()
            self.history.passphrase = None
        self.history = self.poller = self.worker = self.stop = None

    def close_re550(self):
        if self.re550 is not None:
            self.re550.close()
            self.re550 = None

    def extender(self):
        with self.lock:
            if self.history is not None and self.re550_factory is not None and self.re550 is None:
                self.re550 = self.re550_factory(self.history.vault)
            return self.re550

    def activate(self):
        self.close()
        with self.auth_lock:
            self.gateway_access.clear()
        source = self.settings.get("source", "gateway")
        if source == "saved" or not self.settings.get("source"):
            source = "gateway"
            self.save(source=source, gateway=self.settings.get("gateway", self.args.gateway))
        protected = self.settings.get("protected")
        if protected:
            self.history = UnlockedHistory(Vault(Path(protected["vault"])), Path(protected["key"]),
                                           require_passphrase=not protected.get("key_only", False))
        elif self.vault_path is not None:
            self.history = UnlockedHistory(Vault(self.vault_path), self.key_path)
        elif not self.database.exists():
            with closing(sqlite3.connect(self.database)) as db:
                init_history(db)
        if self.history is not None:
            self.stop = Event()
            self.worker = Thread(target=self.history.monitor, args=(self.stop,), daemon=True)
            self.worker.start()
        if source == "gateway" and not self.args.view_only:
            args = SimpleNamespace(gateway=self.settings.get("gateway", self.args.gateway), interval=self.args.interval, timeout=40,
                                   firewall_timeout=12, baseline_days=3, spike_factor=3.0, spike_min=20, once=False)
            self.poller = DashboardPoller(self.history.vault if self.history else None,
                                          self.root / "siem-history.lock", args, db_path=self.database)

    def enable_encryption(self, fields):
        usb = usb_directory(fields.get("usb", ""))
        pending = self.settings.get("pending")
        if not pending or not pending.get("key_only"):
            filename = f"home-siem-{secrets.token_hex(8)}.pem"
            vault_path = self.root / f"{Path(filename).stem}.db"
            pending = {"key": str(usb / filename), "vault": str(vault_path), "key_only": True}
            self.save(pending=pending)
        key, vault = (Path(pending[name]) for name in ("key", "vault"))
        if key.parent != usb:
            raise ValueError("Reconnect the USB drive at its original path to resume.")
        # Stop this dashboard's poller and guard against another history poller during migration.
        self.close()
        try:
            with poll_lock(self.root / "siem-history.lock"):
                if key.exists():
                    private = serialization.load_pem_private_key(key.read_bytes(), password=None)
                else:
                    if vault.exists():
                        raise ValueError("Reconnect the original USB key for this vault.")
                    private = rsa.generate_private_key(public_exponent=65537, key_size=3072)
                    temporary = key.with_suffix(".pem.tmp")
                    with temporary.open("wb") as stream:
                        stream.write(key_bytes(private))
                        stream.flush()
                        os.fsync(stream.fileno())
                    temporary.replace(key)
                if not vault.exists():
                    temporary = vault.with_suffix(".db.building")
                    temporary.unlink(missing_ok=True)
                    if self.vault_path is None:
                        create_vault(temporary, private, self.database if self.database.is_file() else None)
                    else:
                        previous = UnlockedHistory(Vault(self.vault_path), self.key_path)
                        try:
                            with previous.read_db() as original:
                                create_vault(temporary, private)
                                staged = Vault(temporary)
                                with staged.connect() as db, db:
                                    staged.write(db, seed_image(original))
                        finally:
                            previous.close()
                    temporary.replace(vault)
                if Vault(vault).public.public_numbers() != private.public_key().public_numbers():
                    raise ValueError("The saved vault does not match this key.")
                self.save(stage="done", protected=pending, pending=None)
                self.activate()
        except (LockedError, OSError, sqlite3.Error, TypeError, ValueError, SystemExit):
            raise ValueError("Encryption setup paused. Reconnect the same USB drive to retry. "
                             "For an existing vault, also check its original key. Your original data is preserved.") from None

    def session(self, handler):
        cookie = SimpleCookie()
        try:
            cookie.load(handler.headers.get("Cookie", ""))
        except CookieError:
            return None
        item = cookie.get(COOKIE)
        if not item:
            return None
        with self.auth_lock:
            now = monotonic()
            for token, deadline in tuple(self.sessions.items()):
                if deadline <= now:
                    del self.sessions[token]
                    self.gateway_access.discard(token)
            return item.value if item.value in self.sessions else None

    def gateway_needs_code(self, handler):
        if self.settings.get("source") != "gateway":
            return False
        token = self.session(handler)
        with self.auth_lock:
            return token not in self.gateway_access

    def authorize_gateway(self, handler, code):
        with self.lock:
            token = self.session(handler)
            if not token or self.settings.get("source") != "gateway":
                raise ValueError("Sign in and select the BGW320 source first.")
            if not 0 < len(code) <= 128 or not code.isprintable():
                raise ValueError("Enter your BGW320 Device Access Code.")
            try:
                asyncio.run(verify_gateway_code(self.settings.get("gateway", self.args.gateway), code))
            except ValueError:
                if self.poller:
                    self.poller.audit("Gateway Sign-In Attempt", "Unverified")
                raise
            if self.poller:
                if self.poller.status[0] == "running":
                    self.poller.audit("Gateway Sign-In Attempt", "Verified")
                else:
                    self.poller.start(code)
            with self.auth_lock:
                if token in self.sessions:
                    self.gateway_access.add(token)

    def redirect(self, handler, path, *, login=False, logout=False):
        handler.send_response(303)
        handler.send_header("Location", path)
        handler.send_header("Cache-Control", "no-store")
        if login or logout:
            token, age = "", 0
            with self.auth_lock:
                if login:
                    token, age = secrets.token_urlsafe(32), SESSION_SECONDS
                    self.sessions[token] = monotonic() + age
            handler.send_header("Set-Cookie", f"{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}")
        handler.end_headers()

    def form(self, action, fields, button):
        submit = f'<div class="setup-actions"><button>{button}</button></div>' if button else ""
        return (f'<form method="post" action="/setup"><input type="hidden" name="token" value="{self.csrf}">'
                f'<input type="hidden" name="action" value="{action}">{fields}{submit}</form>')

    def page(self, handler, message="", *, status=200):
        session = self.session(handler)
        stage = self.settings.get("stage")
        step = ""
        if not stage:
            step, title = "Step 1 of 3", "Create Local Admin"
            form = self.form("account", setup_field("username", "Username", "e.g. home-admin",
                                                   'maxlength="40" autocomplete="username" required')
                             + password_field("password", "Password (12+ characters)", new=True), "Create Account")
        elif not session:
            title = "Sign In to Home SIEM"
            form = self.form("login", setup_field("username", "Username", "Your SIEM username",
                                                 'maxlength="40" autocomplete="username" required')
                             + password_field("password", "Password").replace('autocomplete="off"', 'autocomplete="current-password"'),
                             "Sign In")
        elif stage == "gateway":
            step, title = "Step 2 of 3", "Connect a Data Source"
            form = self.gateway_form()
        elif stage == "encryption" or self.settings.get("pending"):
            step, title = "Step 3 of 3", "Protect Stored History"
            form = self.encryption_form()
        else:
            title = "SIEM Setup and Status"
            form = self.status_page(needs_code=self.gateway_needs_code(handler))
        step_label = f'<p class="setup-step">{step}</p>' if step else ""
        flash = f'<p role="status" class="notice">{escape(message)}</p>' if message else ""
        nonce = secrets.token_urlsafe(24)
        raw = f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
        <title>{title} · Home SIEM</title><style>
        :root{{color-scheme:dark;font:14px/1.45 system-ui;background:#080e17;color:#e8f0fa}}
        *{{box-sizing:border-box}}
        main{{width:min(450px,calc(100% - 28px));margin:8vh auto;padding:20px;background:#101b29;border:1px solid #30445c;border-radius:14px}}
        .setup-step{{margin:0 0 4px;color:#89dace;font-size:.82rem;font-weight:650}}
        h1{{font-size:1.45rem;margin:0 0 12px}} p{{color:#b9cada;margin:8px 0}} a{{color:#85e2d1}}
        form{{display:grid;gap:9px;margin:12px 0}} form:last-child{{margin-bottom:0}}
        label{{display:grid;gap:4px}} input,button{{font:inherit;padding:8px 10px;border-radius:7px;border:1px solid #47607a}}
        input{{width:100%;min-width:0}}
        input::placeholder{{color:#9aaabe;opacity:1}}
        button{{cursor:pointer;font-weight:650;background:#77dfc9;color:#0d2b30}}
        .setup-actions{{display:flex;flex-wrap:wrap;gap:7px}} .subtle,[data-browse-usb]{{background:#192b3d;color:#e4eef9}}
        main details{{margin:10px 0;border-top:1px solid #30445c;padding-top:8px}}
        summary{{cursor:pointer;color:#b9cada}}
        .notice{{color:#ffda9c}} dl{{display:grid;grid-template-columns:auto minmax(0,1fr);gap:5px 12px;margin:0 0 12px}}
        dt{{color:#b9cada}} dd{{margin:0;font-weight:650;overflow-wrap:anywhere}}
        .notice:empty{{margin:0}}
        .usb-folder-row{{display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:end;gap:8px}}
        button:disabled{{opacity:.55;cursor:wait}}
        .setup-busy{{display:flex;align-items:center;gap:8px;position:sticky;top:0;padding:10px;border-radius:8px;background:#18333a;color:#a9f1e2}}
        .setup-busy[hidden]{{display:none}}
        .setup-busy::before{{content:"";width:15px;height:15px;border:2px solid #3e6866;border-top-color:currentColor;
            border-radius:50%;animation:busy-spin .75s linear infinite;flex:none}}
        @keyframes busy-spin{{to{{transform:rotate(360deg)}}}}
        @media(prefers-reduced-motion:reduce){{.setup-busy::before{{animation:none}}}}
        </style><main>{step_label}<h1>{title}</h1>{flash}<p id="setup-busy" class="setup-busy" role="status" hidden></p>
        <p id="picker-message" class="notice" role="status"></p>{form}</main>
        <script nonce="{nonce}">
        const indicator = document.getElementById('setup-busy');
        let locked = null;
        function busy(message) {{
            locked = [...document.querySelectorAll('button:not(:disabled)')];
            locked.forEach(button => {{ button.disabled = true; }});
            indicator.textContent = message;
            indicator.hidden = false;
        }}
        function ready() {{
            locked?.forEach(button => {{ button.disabled = false; }});
            locked = null;
            indicator.hidden = true;
        }}
        window.addEventListener('pageshow', ready);
        document.addEventListener('submit', event => {{
            if (locked) {{ event.preventDefault(); return; }}
            const action = event.target.elements.action?.value;
            const messages = {{connect:'Connecting to the gateway…', encrypt:'Preparing encrypted history…',
                unlock:'Checking the USB key…', account:'Creating your account…', login:'Signing in…',
                poll:'Starting gateway polling…'}};
            busy(messages[action] || 'Saving…');
        }});
        document.addEventListener('click', async event => {{
            const browse = event.target.closest('[data-browse-usb]');
            if (!browse || locked) return;
            const keyFile = browse.dataset.browseUsb === 'key';
            const message = document.getElementById('picker-message');
            message.textContent = '';
            busy(keyFile ? 'Choose the USB key file in the Windows dialog…' : 'Choose the USB folder in the Windows dialog…');
            let applyKey = false;
            try {{
                const response = await fetch('/setup', {{method:'POST', body:new URLSearchParams({{
                    action:keyFile ? 'browse-key' : 'browse-usb', token:browse.form.elements.token.value
                }})}});
                const result = await response.json();
                if (!response.ok) throw new Error(result.message);
                const selected = keyFile ? result.key : result.folder;
                if (selected) {{
                    browse.form.elements[keyFile ? 'key' : 'usb'].value = selected;
                    applyKey = keyFile && browse.form.querySelector('[data-apply-usb-key]') !== null;
                }}
            }} catch (error) {{
                message.textContent = error instanceof SyntaxError ? 'Could not browse. Enter the USB path manually.' : error.message;
            }} finally {{
                ready();
                if (applyKey) browse.form.requestSubmit();
                else browse.focus();
            }}
        }});
        document.addEventListener('change', event => {{
            const field = event.target;
            if (field.matches('[data-apply-usb-key]') && field.value.trim() && !locked) field.form.requestSubmit();
        }});
        </script></html>""".encode("utf-8")
        handler.send_response(status)
        handler.send_header("Content-Type", "text/html; charset=utf-8")
        handler.send_header("Cache-Control", "no-store")
        handler.send_header("X-Frame-Options", "DENY")
        handler.send_header("Referrer-Policy", "same-origin")
        handler.send_header("Content-Security-Policy", f"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; "
                            "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        handler.send_header("Content-Length", str(len(raw)))
        handler.end_headers()
        handler.wfile.write(raw)

    def gateway_form(self):
        host = escape(self.settings.get("gateway", self.args.gateway), quote=True)
        fields = setup_field("gateway", "Gateway IPv4 Address", "e.g. 192.168.1.254",
                             f'value="{host}" maxlength="15" required',
                             detail="192.168.1.254 is the usual AT&T default. Run ipconfig to check the Default Gateway on Windows.")
        fields += password_field("code", "BGW320 Device Access Code")
        return ('<p>Connect an AT&amp;T BGW320 to read device, connection, and firewall data.</p>'
                + self.form("connect", fields, "Connect Gateway"))

    def encryption_form(self):
        pending = self.settings.get("pending")
        folder = escape(str(Path(pending["key"]).parent), quote=True) if pending else ""
        folder_field = setup_field("usb", "USB Folder", r"e.g. E:\SIEM", f'value="{folder}" required',
                                   detail=r"Choose a USB drive or a folder on one, such as E:\ or E:\SIEM.")
        browse = '<button type="button" data-browse-usb>Browse…</button>' if os.name == "nt" else ""
        return ('<p>Use one USB drive to unlock stored history. Keep it safe. Losing the key can make the vault unrecoverable.</p>'
                + self.form("encrypt", f'<div class="usb-folder-row">{folder_field}{browse}</div>',
                            "Resume USB Encryption" if pending else "Set Up USB Encryption")
                + ("" if pending else self.form("finish", "", "Skip Encryption"))
                + '<details><summary>What does encryption protect?</summary>'
                '<p>The vault protects stored logs. Plain SQLite history and downloaded exports remain readable by anyone with file access. '
                'Anyone with the USB key and vault file can unlock the history.</p></details>')

    def status_page(self, *, needs_code=False):
        connected = self.poller.status[0] if self.poller else "inactive"
        protected = self.settings.get("protected")
        protection = "USB key" if protected or self.vault_path else "Off"
        if protected and not protected.get("key_only"):
            protection = "USB + passphrase (existing vault)"
        latest = None
        try:
            from siem_dashboard import history_db, local_time
            if not needs_code:
                with history_db(self.history or self.database) as db:
                    latest, = db.execute("SELECT max(observed_at) FROM history_reads WHERE status='ok'").fetchone()
            if latest:
                latest = local_time(latest)
        except (LockedError, OSError, sqlite3.Error):
            if self.history:
                protection += " · Locked"
        details = (f'<dl><dt>Data Source</dt><dd>AT&amp;T BGW320</dd><dt>Gateway Polling</dt><dd>{escape(connected.title())}</dd>'
                   f'<dt>Encryption</dt><dd>{escape(protection)}</dd><dt>Latest Successful Read</dt><dd>{escape(latest or "Unavailable")}</dd></dl>')
        unlock = ""
        if self.history and protected and not needs_code:
            needs_passphrase = self.history.require_passphrase
            fields = setup_field("key", "USB Key Path",
                                 r"e.g. E:\SIEM\home-siem-example.pem",
                                 "" if needs_passphrase else "required data-apply-usb-key")
            browse = '<button type="button" data-browse-usb="key">Browse…</button>' if os.name == "nt" else ""
            fields = f'<div class="usb-folder-row">{fields}{browse}</div>'
            if needs_passphrase:
                fields = password_field("passphrase", "Existing Vault Passphrase") + fields
            unlock = ('<details><summary>Use a Different USB Path</summary>'
                      '<p>Select the .pem key file that Home SIEM created on your USB drive.</p>'
                      + self.form("unlock", fields, "Use Key" if needs_passphrase else None) + '</details>')
        destination = ('<a href="/">Enter Device Access Code</a>' if needs_code or (self.poller and connected != "running")
                       else '<a href="/history-overview">Open Dashboard</a>')
        options = '<details><summary>Change Data Source</summary>' + self.gateway_form() + '</details>'
        encryption = '<details><summary>Set Up USB Encryption</summary>' + self.encryption_form() + '</details>'
        return (details + f'<p>{destination}</p>' + unlock
                + options + ("" if self.settings.get("protected") or needs_code else encryption)
                + self.form("logout", "", "Sign Out"))

    def get(self, handler, path):
        if path == "/setup":
            self.page(handler)
            return True
        if not self.session(handler) or self.settings.get("stage") != "done" or self.settings.get("pending"):
            self.redirect(handler, "/setup")
            return True
        return False

    def post(self, handler, path):
        if path != "/setup":
            if not self.session(handler) or self.settings.get("stage") != "done" or self.settings.get("pending"):
                handler.send_error(403, "Sign in and finish local setup first.")
                return True
            return False
        try:
            length = int(handler.headers.get("Content-Length", "0"))
            if not 0 < length <= 8192 or handler.headers.get_content_type() != "application/x-www-form-urlencoded":
                raise ValueError
            fields = {name: values[0] for name, values in parse_qs(handler.rfile.read(length).decode("utf-8")).items()}
        except (ValueError, UnicodeError):
            handler.send_error(400, "Invalid setup form.")
            return True
        if not compare_digest(fields.get("token", "").encode(), self.csrf.encode()):
            handler.send_error(403, "Invalid setup token.")
            return True
        if fields.get("action") in ("browse-usb", "browse-key"):
            key_file = fields["action"] == "browse-key"
            stage = self.settings.get("stage")
            available = (stage == "done" and self.history and self.settings.get("protected")
                         if key_file else stage in ("encryption", "done"))
            if not self.session(handler) or not available:
                handler.send_json(403, {"message": "The USB picker is unavailable at this setup step."})
            elif not self.picker_lock.acquire(blocking=False):
                handler.send_json(409, {"message": "The USB folder picker is already open."})
            else:
                try:
                    result = {"key": choose_usb_path(key_file=True)} if key_file else {"folder": choose_usb_folder()}
                    handler.send_json(200, result)
                except (ValueError, OSError) as error:
                    handler.send_json(400, {"message": str(error) if isinstance(error, ValueError)
                                            else "The selected USB path could not be opened."})
                finally:
                    self.picker_lock.release()
            return True
        try:
            self.action(handler, fields)
        except (ValueError, LockedError, OSError, sqlite3.Error) as error:
            message = str(error) if isinstance(error, ValueError) else "History remains locked or storage is unavailable. Check your key and passphrase."
            self.page(handler, message, status=400)
        return True

    def action(self, handler, fields):
        action = fields.get("action")
        with self.lock:
            stage = self.settings.get("stage")
            if not stage and action == "account":
                user, password = fields.get("username", "").strip(), fields.get("password", "")
                if not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", user) or not 12 <= len(password) <= 256:
                    raise ValueError("Use a username with letters, digits, dots, hyphens or underscores and a password of 12–256 characters.")
                self.save(stage="gateway", username=user, password=self.hasher.hash(password))
                self.redirect(handler, "/setup", login=True)
                return
            if stage and action == "login":
                now = monotonic()
                if now < self.next_login:
                    raise ValueError("Too many attempts. Wait before trying again.")
                password = fields.get("password", "")
                try:
                    valid = len(password) <= 256 and self.hasher.verify(self.settings["password"], password)
                except (VerificationError, InvalidHashError):
                    valid = False
                if not valid or fields.get("username") != self.settings["username"]:
                    self.failures += 1
                    self.next_login = now + min(30, 2 ** min(self.failures - 1, 5))
                    raise ValueError("Incorrect username or password.")
                if self.hasher.check_needs_rehash(self.settings["password"]):
                    self.save(password=self.hasher.hash(password))
                self.failures = 0
                self.redirect(handler, "/setup" if stage != "done" else "/", login=True)
                return
            session = self.session(handler)
            if not session:
                handler.send_error(403, "Sign in to continue setup.")
                return
            if action == "logout":
                with self.auth_lock:
                    self.sessions.pop(session, None)
                    self.gateway_access.discard(session)
                self.redirect(handler, "/setup", logout=True)
                return
            if self.settings.get("pending") and action != "encrypt":
                raise ValueError("Finish the pending encryption setup first.")
            if (stage == "done" and not self.settings.get("pending") and action in ("encrypt", "unlock")
                    and self.gateway_needs_code(handler)):
                raise ValueError("Enter the Gateway Device Access Code first.")
            if action == "connect" and stage in ("gateway", "done"):
                host, code = gateway_address(fields.get("gateway", "")), fields.get("code", "")
                if not 0 < len(code) <= 128 or not code.isprintable():
                    raise ValueError("Enter your BGW320 Device Access Code.")
                asyncio.run(test_gateway(host, code))
                self.save(source="gateway", gateway=host, stage="encryption" if stage == "gateway" else "done")
                if stage == "done":
                    self.activate()
            elif action == "finish" and stage == "encryption":
                self.save(stage="done")
                self.activate()
            elif action == "encrypt" and stage in ("encryption", "done") and not self.settings.get("protected"):
                self.enable_encryption(fields)
            elif action == "unlock" and stage == "done" and self.history is not None and self.settings.get("protected"):
                password = fields.get("passphrase", "")
                if self.history.require_passphrase and not 0 < len(password) <= 256:
                    raise ValueError("Enter the vault passphrase.")
                if fields.get("key"):
                    key = usb_key_file(fields["key"])
                    with self.history.lock:
                        previous = self.history.key_path
                        self.history.key_path = key
                        try:
                            if self.history.require_passphrase:
                                self.history.unlock(password)
                            else:
                                self.history.check_key()
                        except LockedError:
                            self.history.key_path = previous
                            raise
                    self.save(protected={**self.settings["protected"], "key": str(key)})
                elif self.history.require_passphrase:
                    self.history.unlock(password)
                else:
                    raise ValueError("Enter the USB key file path.")
            else:
                raise ValueError("This action is unavailable at the current setup step.")
            self.redirect(handler, "/setup")
