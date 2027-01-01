"""Local onboarding, administration and access control for the dashboard."""

import asyncio
from contextlib import closing
from datetime import datetime, timezone
from hmac import compare_digest
from html import escape
from http.cookies import CookieError, SimpleCookie
import ipaddress
import json
import logging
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

from siem_history import DashboardPoller, GatewayReader, PollLockUnavailable, init_history, poll_lock
from siem_sealed import LockedError, UnlockedHistory, Vault, create_vault, seed_image
from siem_storage import clear_plain_database, storage_usage
from siem_workbench import DEFAULT_AUDIT_LIMIT, MAX_AUDIT_LIMIT, audit


COOKIE = "home_siem_session"
SESSION_SECONDS = 8 * 3600
PRIVATE_NETWORKS = tuple(ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def load_settings(path):
    settings = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(settings, dict) or settings.get("stage") not in ("gateway", "encryption", "done"):
        raise ValueError("Local SIEM setup configuration is unreadable.")
    return settings


def save_settings(path, settings):
    temporary = path.with_suffix(".json.tmp")
    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(settings, stream, indent=2)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def reset_local_password(root, prompt_username, prompt_password):
    with poll_lock(root / "siem-setup.lock"):
        path = root / "siem-local.json"
        if not path.is_file():
            raise ValueError("No local account exists. Open Home SIEM to create one.")
        settings = load_settings(path)
        username = prompt_username("Home SIEM username (case sensitive): ")
        if username != settings["username"]:
            raise ValueError("Username did not match. Enter the username you created during setup.")
        password = prompt_password("New local password (12–256 characters): ")
        if not 12 <= len(password) <= 256:
            raise ValueError("Use a password of 12–256 characters.")
        if password != prompt_password("Confirm new local password: "):
            raise ValueError("Passwords did not match.")
        save_settings(path, {**settings, "password": PasswordHasher().hash(password)})


def gateway_address(value):
    try:
        address = ipaddress.IPv4Address(value.strip())
    except ValueError:
        raise ValueError("Enter the gateway's local IPv4 address.") from None
    if not any(address in network for network in PRIVATE_NETWORKS):
        raise ValueError("Enter a private LAN address for the gateway.")
    return str(address)


def gateway_code_help(address, *, address_field=False):
    try:
        url = f"http://{gateway_address(address)}"
    except ValueError:
        location = "open your BGW320’s local address in a browser"
    else:
        location = f'<a href="{url}" target="_blank" rel="noopener noreferrer">{url}</a>'
        location = f"open {location}"
        if address_field:
            location += " or the address you entered above"
    return (
        '<details class="gateway-code-help"><summary>Where is the Device Access Code?</summary>'
        '<p>Check the label on the back of your BGW320 for the default code. If you changed it, use your current code.</p>'
        f'<p>While connected to your home network, {location}. Look for <strong>Device → Access Code</strong> '
        'in the AT&amp;T gateway menu. Some firmware versions may show a different menu.</p></details>'
    )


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
        self.clear_review = None
        self.next_login = 0.0
        self.failures = 0
        self.history = self.poller = self.worker = self.stop = None
        self.re550_factory = self.re550 = None
        self.settings = load_settings(self.config) if self.config.exists() else {}
        if self.settings.get("source") == "demo":
            self.save(source="gateway", gateway=self.settings.get("gateway", self.args.gateway))
        if self.settings.get("stage") == "done" and not self.settings.get("pending"):
            self.activate()

    def save(self, **changes):
        settings = {**self.settings, **changes}
        save_settings(self.config, settings)
        self.settings = settings

    @property
    def audit_limit(self):
        limit = self.settings.get("audit_limit")
        return limit if type(limit) is int and 1 <= limit <= MAX_AUDIT_LIMIT else DEFAULT_AUDIT_LIMIT

    def audit_sign_in(self, result):
        try:
            pending = self.settings.get("pending")
            protected = self.settings.get("protected")
            pending_path = Path(pending["vault"]) if pending else None
            if pending_path and pending_path.is_file():
                vault = Vault(pending_path)
            elif self.history:
                vault = self.history.vault
            elif protected or self.vault_path:
                vault = Vault(Path(protected["vault"]) if protected else self.vault_path)
            else:
                vault = None
            if vault is not None:
                vault.append_audit("Dashboard Sign-In", result)
            else:
                with closing(sqlite3.connect(self.database, timeout=2)) as db, db:
                    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='siem_audit'").fetchone():
                        init_history(db)
                    audit(db, datetime.now(timezone.utc).isoformat(), "Dashboard Sign-In", result)
        except (OSError, ValueError, sqlite3.Error):
            logging.warning("Could not save a dashboard sign-in audit entry.")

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
        self.clear_review = None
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
            args = SimpleNamespace(gateway=self.settings.get("gateway", self.args.gateway),
                                   interval=self.settings.get("poll_interval", self.args.interval), timeout=40,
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

    def form(self, action, fields, button, *, button_class=""):
        css = f' class="{button_class}"' if button_class else ""
        submit = f'<div class="setup-actions"><button{css}>{button}</button></div>' if button else ""
        return (f'<form method="post" action="/setup"><input type="hidden" name="token" value="{self.csrf}">'
                f'<input type="hidden" name="action" value="{action}">{fields}{submit}</form>')

    def page(self, handler, message="", *, status=200, clear_review=None):
        session = self.session(handler)
        stage = self.settings.get("stage")
        step = ""
        view = "setup-wizard"
        description = ""
        if not stage:
            step, title = "Step 1 of 3", "Create Local Admin"
            form = self.form("account", setup_field("username", "Username", "e.g. home-admin",
                                                   'maxlength="40" autocomplete="username" required')
                             + password_field("password", "Password (12+ characters)", new=True), "Create Account")
        elif not session:
            title = "Sign In to Home SIEM"
            view = "setup-signin"
            description = "Use the local account you created during setup."
            form = self.form("login", setup_field("username", "Username", "Your SIEM username",
                                                 'maxlength="40" autocomplete="username" required')
                             + password_field("password", "Password").replace('autocomplete="off"', 'autocomplete="current-password"'),
                             "Sign In")
            form += ('<details><summary>Forgot your password?</summary>'
                     '<p>Close Home SIEM. On this PC, open PowerShell in the folder containing '
                     '<code>home_siem.py</code> and run <code>python home_siem.py reset-password</code>. '
                     'If you set up a virtual environment, use <code>.\\.venv\\Scripts\\python.exe</code> in place of '
                     '<code>python</code>.</p><p>Enter the exact username you created during setup, then choose a new password.</p></details>')
        elif stage == "gateway":
            step, title = "Step 2 of 3", "Connect a Data Source"
            form = self.gateway_form()
        elif stage == "encryption" or self.settings.get("pending"):
            step, title = "Step 3 of 3", "Protect Stored History"
            form = self.encryption_form()
        elif clear_review is not None:
            step, title = "Step 2 of 2", "Confirm Clear History"
            form = self.clear_confirmation(clear_review)
        else:
            title, view = "Settings", "setup-settings"
            description = "Manage gateway polling, stored history, and your local account."
            form = self.status_page(needs_code=self.gateway_needs_code(handler))
        step_label = f'<p class="setup-step">{step}</p>' if step else ""
        subtitle = f'<p class="setup-description">{description}</p>' if description else ""
        back = ('<a class="settings-back" href="/history-overview" aria-label="Back to dashboard" '
                'title="Back to dashboard"><span aria-hidden="true">←</span></a>'
                if view == "setup-settings" and not self.gateway_needs_code(handler) else "")
        signin = view == "setup-signin"
        visual = ('<div class="signin-visual" aria-hidden="true">'
                  '<div class="signin-radar"><i></i><i></i><i></i><img src="/home-siem.ico" alt=""></div>'
                  '<div class="signin-pips"><i></i><i></i><i></i><i></i><i></i></div></div>') if signin else ""
        credit = '<p class="signin-credit">Created by <a href="https://github.com/Jerryisnotsus" target="_blank" rel="noopener noreferrer">Jerryisnotsus</a></p>' if signin else ""
        flash = f'<p role="status" class="notice">{escape(message)}</p>' if message else ""
        nonce = secrets.token_urlsafe(24)
        raw = f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
        <title>{title} · Home SIEM</title><style>
        :root{{color-scheme:dark;font:14px/1.45 "Segoe UI",system-ui,sans-serif;background:#080e17;color:#e8f0fa}}
        *{{box-sizing:border-box}}
        body{{margin:0;min-height:100vh;min-height:100dvh;display:flex;flex-direction:column;
            padding:clamp(14px,3vw,28px);background:radial-gradient(ellipse at 50% 20%,#142b38,transparent 64%)}}
        main{{width:min(100%,440px);margin:auto;padding:clamp(16px,4vw,24px);
            background:#101b29;border:1px solid #30445c;border-radius:15px}}
        .setup-signin{{position:relative;width:min(100%,780px);padding:0;
            overflow:hidden;display:grid;grid-template-columns:52% 48%;
            box-shadow:0 22px 54px #0007}}
        .setup-signin .setup-content{{position:relative;z-index:1;min-width:0;padding:clamp(22px,4vw,32px)}}
        .setup-signin h1{{font-size:clamp(23px,3vw,30px);letter-spacing:-.035em}}
        .signin-credit{{font-size:.95rem;margin:16px 0 0;color:#a9bdce}}
        .signin-credit a{{color:#e8f0fa;font-weight:700;text-underline-offset:3px}}
        .signin-visual{{position:absolute;inset:0 0 0 50%;clip-path:polygon(19% 0,100% 0,100% 100%,0 100%);
            display:grid;place-items:center;overflow:hidden;background:
            radial-gradient(ellipse at 62% 44%,#1b756c88,transparent 65%),linear-gradient(145deg,#102b3b,#07131d 80%)}}
        .signin-visual::before{{content:"";position:absolute;inset:0;background:
            linear-gradient(#75dfd018 1px,transparent 1px),linear-gradient(90deg,#75dfd018 1px,transparent 1px);
            background-size:29px 29px;transform:skewX(-10deg) scale(1.12)}}
        .signin-radar{{position:relative;width:clamp(150px,58%,215px);aspect-ratio:1;margin-left:12%;
            display:grid;place-items:center;border-radius:50%;border:1px solid #79dec45f;
            background:radial-gradient(circle,#204f5355,#07131d8c 73%);box-shadow:0 0 55px #52d2ad32}}
        .signin-radar::before{{content:"";position:absolute;inset:0;border-radius:50%;opacity:.65;
            background:conic-gradient(from 0deg,transparent 235deg,#66e6bc55 358deg,transparent 360deg);
            animation:signin-sweep 16s linear infinite}}
        .signin-radar>i{{position:absolute;inset:13%;border:1px solid #a2f4dc42;border-radius:50%;pointer-events:none}}
        .signin-radar>i:nth-child(2){{inset:27%;border-style:dashed}}
        .signin-radar>i:nth-child(3){{inset:-11%;border-color:#5bd9b642;animation:signin-pulse 7s ease-in-out infinite}}
        .signin-radar img{{position:relative;width:29%;height:29%;filter:drop-shadow(0 0 14px #37c9ab88)}}
        .signin-pips{{position:absolute;right:10%;bottom:13%;display:flex;gap:5px;align-items:end;height:28px}}
        .signin-pips i{{width:4px;height:100%;border-radius:5px;background:#7de9bf;opacity:.55;transform-origin:bottom;
            animation:signin-pips 5s ease-in-out infinite alternate}}
        .signin-pips i:nth-child(2n){{animation-delay:-1.8s}}
        .signin-pips i:nth-child(3n){{animation-delay:-3s}}
        @keyframes signin-sweep{{to{{transform:rotate(360deg)}}}}
        @keyframes signin-pulse{{50%{{transform:scale(1.08);opacity:.35}}}}
        @keyframes signin-pips{{0%,100%{{transform:scaleY(.3)}}50%{{transform:scaleY(1)}}}}
        @media(max-width:650px){{
            .setup-signin{{width:min(100%,440px);display:block}}
            .signin-visual{{display:none}}
        }}
        @media(prefers-reduced-motion:reduce){{
            .signin-radar::before,.signin-radar>i,.signin-pips i{{animation:none}}
        }}
        .setup-heading{{display:flex;align-items:center;gap:10px;padding-bottom:12px;margin-bottom:12px;border-bottom:1px solid #27394b}}
        .setup-heading>div{{min-width:0}}
        .setup-logo{{width:42px;height:42px;flex:none;object-fit:contain;background:#102d33;border:1px solid #35575b;border-radius:12px;padding:7px}}
        .setup-description{{margin:4px 0 0}}
        .setup-signin form{{gap:12px}}
        .setup-signin .setup-actions button{{width:100%;min-height:42px}}
        .setup-settings{{width:min(100%,752px);padding:clamp(12px,3vw,18px);background:#0c1622}}
        .settings-back{{display:grid;place-items:center;flex:none;width:40px;height:40px;
            border:1px solid #35575b;border-radius:10px;background:#102d33;
            font-size:1.35rem;text-decoration:none}}
        .settings-back:hover{{background:#194447}}
        .settings-grid{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;align-items:start}}
        .settings-card{{min-width:0;margin:0;padding:13px;background:#101b29;border:1px solid #30445c;border-radius:12px}}
        .settings-card h2{{font-size:1rem;margin:0 0 9px}}
        .settings-summary,.settings-account{{grid-column:1 / -1}}
        .settings-summary dl{{grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;margin-bottom:0}}
        .settings-summary dl>div{{min-width:0;padding:9px;background:#0b1521;border:1px solid #26374a;border-radius:7px}}
        .settings-summary dt{{font-size:.76rem;margin-bottom:4px}}
        .settings-summary dd{{font-size:.9rem}}
        .settings-summary a{{display:inline-flex;align-items:center;margin-top:10px;padding:7px 10px;border:1px solid #3b746d;
            border-radius:7px;text-decoration:none;font-weight:650;background:#153435}}
        .settings-account{{display:flex;align-items:center;justify-content:space-between;gap:12px}}
        .settings-account h2{{margin-bottom:2px}}
        .settings-account p,.settings-account form{{margin:0}}
        .settings-account>div{{min-width:0;overflow-wrap:anywhere}}
        .settings-account>button{{flex:none}}
        button.danger{{background:#a93444;border-color:#ee7182;color:#fff4f5}}
        .signout-dialog{{width:min(360px,calc(100% - 28px));padding:19px;background:#101b29;
            color:#e8f0fa;border:1px solid #44556b;border-radius:12px}}
        .signout-dialog::backdrop{{background:#050b14b8}}
        .signout-dialog h2{{margin:0}}
        .signout-dialog-actions{{display:flex;justify-content:flex-end;gap:8px;margin-top:14px}}
        .signout-dialog-actions form{{margin:0}}
        @media(max-width:620px){{
            .settings-grid{{grid-template-columns:minmax(0,1fr)}}
            .settings-summary dl{{grid-template-columns:repeat(2,minmax(0,1fr))}}
        }}
        .setup-step{{margin:0 0 4px;color:#89dace;font-size:.82rem;font-weight:650}}
        h1{{font-size:1.45rem;margin:0;line-height:1.2}} p{{color:#b9cada;margin:8px 0}} a{{color:#85e2d1}}
        form{{display:grid;gap:9px;margin:10px 0}} form:last-child{{margin-bottom:0}}
        label{{display:grid;gap:4px}} input,button{{font:inherit;padding:8px 10px;border-radius:7px;border:1px solid #47607a}}
        input{{width:100%;min-width:0}}
        input::placeholder{{color:#9aaabe;opacity:1}}
        button{{cursor:pointer;font-weight:650;background:#77dfc9;color:#0d2b30}}
        .setup-actions{{display:flex;flex-wrap:wrap;gap:7px}} .subtle,[data-browse-usb]{{background:#192b3d;color:#e4eef9}}
        main details{{margin:8px 0 0;border-top:1px solid #30445c;padding-top:8px}}
        summary{{cursor:pointer;color:#b9cada}}
        .storage-block{{border-top:1px solid #30445c;padding-top:10px;margin-top:12px}}
        .settings-card>.storage-block{{border:0;margin:0;padding:0}}
        .storage-heading{{display:flex;justify-content:space-between;gap:10px;align-items:baseline}}
        .storage-meter{{display:block;width:100%;height:12px;accent-color:#77dfc9;margin:7px 0}}
        .storage-block small{{color:#b9cada}}
        .storage-block label:has([type=checkbox]){{display:flex;align-items:center;gap:7px}}
        .storage-block input[type=checkbox]{{width:auto}}
        form:has([value=clear-confirm]) button{{background:#ffd1cb;color:#681e18;border-color:#ee8080}}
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
        :focus-visible{{outline:2px solid #8ae7d3;outline-offset:2px}}
        </style><main class="{view}"><div class="setup-content"><header class="setup-heading">
        {back}
        <img class="setup-logo" src="/home-siem.ico" width="42" height="42" alt="">
        <div>{step_label}<h1>{title}</h1>{subtitle}</div></header>
        {flash}<p id="setup-busy" class="setup-busy" role="status" hidden></p>
        <p id="picker-message" class="notice" role="status"></p>{form}{credit}</div>{visual}</main>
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
            if (event.target.method === 'dialog') return;
            if (locked) {{ event.preventDefault(); return; }}
            const action = event.target.elements.action?.value;
            const messages = {{connect:'Connecting to the gateway…', encrypt:'Preparing encrypted history…',
                unlock:'Checking the USB key…', account:'Creating your account…', login:'Signing in…',
                poll:'Starting gateway polling…', 'clear-confirm':'Clearing saved history…'}};
            busy(messages[action] || 'Saving…');
        }});
        document.addEventListener('click', async event => {{
            if (event.target.closest('[data-confirm-signout]') && !locked) {{
                document.getElementById('signout-dialog').showModal();
                return;
            }}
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
        handler.send_header("X-Content-Type-Options", "nosniff")
        handler.send_header("X-Frame-Options", "DENY")
        handler.send_header("Referrer-Policy", "same-origin")
        handler.send_header("Content-Security-Policy", f"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; "
                            "img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        handler.send_header("Content-Length", str(len(raw)))
        handler.end_headers()
        handler.write_body(raw)

    def gateway_form(self):
        address = self.settings.get("gateway", self.args.gateway)
        host = escape(address, quote=True)
        fields = setup_field("gateway", "Gateway IPv4 Address", "e.g. 192.168.1.254",
                             f'value="{host}" maxlength="15" required',
                             detail="192.168.1.254 is the usual AT&T default. Run ipconfig to check the Default Gateway on Windows.")
        fields += password_field("code", "BGW320 Device Access Code")
        return ('<p>Connect an AT&amp;T BGW320 to read device, connection, and firewall data.</p>'
                + self.form("connect", fields, "Connect Gateway") + gateway_code_help(address, address_field=True))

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

    def storage_page(self):
        path = self.history.vault.path if self.history else self.database
        try:
            total, reusable = storage_usage(path)
        except (OSError, sqlite3.Error):
            return '<section class="storage-block"><strong>Database Storage</strong><p>Size unavailable.</p></section>'
        chart = (f'<meter class="storage-meter" min="0" max="{total}" value="{total-reusable}" '
                 'aria-label="Allocated database space in use"></meter>') if total else ""
        reuse_text = ("No reusable space inside the database" if not reusable else
                      "Less than 0.1 MiB reusable inside the database" if reusable < 104858 else
                      f"{reusable / 1048576:,.1f} MiB reusable inside the database")
        options = ('<label><input type="checkbox" name="keep_watchlist" value="yes" checked>Keep watchlist</label>'
                   '<label><input type="checkbox" name="keep_devices" value="yes" checked>Keep device history</label>'
                   '<p>Trusted devices, device comments, and detection settings are always kept.</p>')
        return (f'<section class="storage-block"><div class="storage-heading"><strong>Database Storage</strong>'
                f'<span>{total / 1048576:,.1f} MiB on disk</span></div>{chart}'
                f'<small>{reuse_text}</small>'
                '<details><summary>Clear History</summary><p>Step 1 of 2 · Choose what to keep.</p>'
                + self.form("clear-review", options, "Review What Will Be Cleared") + '</details></section>')

    def polling_settings(self):
        interval = self.settings.get("poll_interval", self.args.interval)
        field = setup_field("interval", "Seconds between polls", "e.g. 60",
                            f'type="number" min="1" max="86400" step="1" value="{interval}" required',
                            detail="This changes polling started from the dashboard. Feed failures still use backoff.")
        return (f'<details><summary>Change Poll Interval · {interval} s</summary>'
                + self.form("poll-interval", field, "Save Poll Interval") + '</details>')

    def clear_confirmation(self, review):
        _, _, nonce, keep_watchlist, keep_devices = review
        keep_watch = "Keep the watchlist." if keep_watchlist else "Delete the watchlist."
        keep_device = "Keep device history." if keep_devices else "Keep only the latest observation for each trusted device."
        fields = (f'<input type="hidden" name="confirmation" value="{nonce}">'
                  '<p>Delete saved connections, firewall events, alerts, incidents, and audit history from the active database. '
                  'Trusted devices, device comments, and settings stay. Local backups and capture files are untouched.</p>'
                  f'<ul><li>{keep_watch}</li><li>{keep_device}</li></ul>'
                  '<p>Polling will stop. You’ll need the Device Access Code to start it again.</p>'
                  + setup_field("phrase", "Confirmation", "Type CLEAR HISTORY", 'required maxlength="30"')
                  + password_field("password", "Your SIEM Password"))
        return self.form("clear-confirm", fields, "Permanently Clear History") + self.form("clear-cancel", "", "Cancel")

    def erase_history(self, *, keep_watchlist, keep_devices):
        if self.history is not None:
            with self.history.read_db():
                pass
        self.close_re550()
        if self.poller is not None:
            previous = self.poller
            previous.close()
            self.poller = DashboardPoller(previous.vault, previous.lock_path, previous.args, db_path=previous.db_path)
        with self.auth_lock:
            self.gateway_access.clear()
        options = {"keep_watchlist": keep_watchlist, "keep_devices": keep_devices}
        try:
            with poll_lock(self.root / "siem-history.lock"):
                if self.history is not None:
                    return self.history.clear_history(**options)
                return clear_plain_database(self.database, **options)
        except PollLockUnavailable:
            raise ValueError("Stop the standalone history poller before clearing history.") from None

    def confirm_storage_action(self, handler, fields, session):
        if fields["action"] == "clear-review":
            self.clear_review = (session, monotonic() + 300, secrets.token_urlsafe(24),
                                 fields.get("keep_watchlist") == "yes", fields.get("keep_devices") == "yes")
            self.page(handler, clear_review=self.clear_review)
            return
        review = self.clear_review
        if (not review or review[0] != session or monotonic() >= review[1]
                or not compare_digest(review[2].encode(), fields.get("confirmation", "").encode())):
            raise ValueError("Start a new Clear History review.")
        message = ""
        if fields.get("phrase", "").strip() != "CLEAR HISTORY":
            message = "Type CLEAR HISTORY to confirm."
        elif monotonic() < self.next_login:
            message = "Wait before trying your password again."
        else:
            password = fields.get("password", "")
            try:
                accepted = 0 < len(password) <= 256 and self.hasher.verify(self.settings["password"], password)
            except (VerificationError, InvalidHashError):
                accepted = False
            if not accepted:
                self.failures += 1
                self.next_login = monotonic() + min(30, 2 ** min(self.failures - 1, 5))
                message = "Incorrect SIEM password."
        if message:
            self.page(handler, message, status=400, clear_review=review)
            return
        self.clear_review = None
        self.failures = 0
        compacted = self.erase_history(keep_watchlist=review[3], keep_devices=review[4])
        message = "History cleared. Trusted devices and settings were kept."
        if not compacted:
            message += " SQLite can reuse the freed space."
        self.page(handler, message)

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
        polling_labels = {"waiting": "Waiting for code", "starting": "Connecting", "running": "Active",
                          "error": "Needs attention", "inactive": "Off"}
        details = ('<dl><div><dt>Gateway</dt><dd>AT&amp;T BGW320</dd></div>'
                   f'<div><dt>Polling</dt><dd>{polling_labels.get(connected, "Unavailable")}</dd></div>'
                   f'<div><dt>Encryption</dt><dd>{escape(protection)}</dd></div>'
                   f'<div><dt>Latest Read</dt><dd>{escape(latest or "—")}</dd></div></dl>')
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
        destination = ('<a href="/">Enter Device Access Code</a>'
                       if needs_code or (self.poller and connected != "running") else "")
        options = '<details><summary>Change Gateway Address</summary>' + self.gateway_form() + '</details>'
        encryption = '<details><summary>Set Up USB Encryption</summary>' + self.encryption_form() + '</details>'
        storage = ("<p>Enter the Device Access Code to manage stored history.</p>" if needs_code else
                   self.storage_page() + unlock + ("" if protected else encryption))
        interval = "" if needs_code else self.polling_settings()
        audit_options = "" if needs_code else (
            '<details><summary>Audit History</summary>'
            + self.form("audit-limit", setup_field(
                "limit", "Recent Entries to Show", "e.g. 1000",
                f'type="number" min="1" max="{MAX_AUDIT_LIMIT}" value="{self.audit_limit}" required',
                detail="Recommended 1,000 entries. Older entries stay saved."), "Save Audit Limit")
            + '</details>')
        username = escape(self.settings.get("username", ""))
        signout = (f'<dialog id="signout-dialog" class="signout-dialog" aria-labelledby="signout-title">'
                   '<h2 id="signout-title">Sign out of Home SIEM?</h2>'
                   '<p>You’ll need to sign in again to view the dashboard.</p><div class="signout-dialog-actions">'
                   '<form method="dialog"><button class="subtle" autofocus>Cancel</button></form>'
                   + self.form("logout", "", "Sign Out", button_class="danger")
                   + '</div></dialog>')
        return ('<div class="settings-grid">'
                f'<section class="settings-card settings-summary"><h2>Connection Status</h2>{details}{destination}</section>'
                f'<section class="settings-card"><h2>Gateway</h2>{interval}{options}{audit_options}</section>'
                f'<section class="settings-card"><h2>Storage &amp; USB</h2>{storage}</section>'
                f'<section class="settings-card settings-account"><div><h2>Local Account</h2><p>{username}</p></div>'
                '<button class="danger" type="button" data-confirm-signout aria-haspopup="dialog">Sign Out</button>'
                f'{signout}</section></div>')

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
                    self.audit_sign_in("Failed")
                    raise ValueError("Incorrect username or password.")
                if self.hasher.check_needs_rehash(self.settings["password"]):
                    self.save(password=self.hasher.hash(password))
                self.failures = 0
                self.audit_sign_in("Succeeded")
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
            if action == "clear-cancel":
                if self.clear_review and self.clear_review[0] == session:
                    self.clear_review = None
                self.redirect(handler, "/setup")
                return
            if self.settings.get("pending") and action != "encrypt":
                raise ValueError("Finish the pending encryption setup first.")
            if (stage == "done" and not self.settings.get("pending")
                    and action in ("encrypt", "unlock", "clear-review", "clear-confirm", "poll-interval", "audit-limit")
                    and self.gateway_needs_code(handler)):
                raise ValueError("Enter the Gateway Device Access Code first.")
            if action == "poll-interval" and stage == "done":
                try:
                    seconds = int(fields.get("interval", ""))
                except ValueError:
                    seconds = 0
                if not 1 <= seconds <= 86400:
                    raise ValueError("Enter a poll interval from 1 to 86,400 seconds.")
                self.save(poll_interval=seconds)
                if self.poller is not None:
                    self.poller.set_interval(seconds)
                self.page(handler, f"Poll interval set to {seconds} seconds.")
                return
            if action == "audit-limit" and stage == "done":
                try:
                    limit = int(fields.get("limit", ""))
                except ValueError:
                    limit = 0
                if not 1 <= limit <= MAX_AUDIT_LIMIT:
                    raise ValueError(f"Enter an audit limit between 1 and {MAX_AUDIT_LIMIT:,}.")
                self.save(audit_limit=limit)
                self.page(handler, f"Audit will show the latest {limit:,} entries.")
                return
            if action in ("clear-review", "clear-confirm") and stage == "done":
                self.confirm_storage_action(handler, fields, session)
                return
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
