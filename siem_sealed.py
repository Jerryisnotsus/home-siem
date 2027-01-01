"""Encrypted SQLite journal with an in-memory view for USB-unlocked history."""

import argparse
from contextlib import closing, contextmanager
import ctypes
from datetime import datetime, timezone
import json
import os
import sqlite3
import threading
import zlib
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

import siem_detections
import siem_history
import siem_re550
import siem_workbench


ENVELOPE = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
SCHEMA = """
    CREATE TABLE public_key (pem BLOB NOT NULL);
    CREATE TABLE sealed_entries (
        id INTEGER PRIMARY KEY, wrapped_key BLOB NOT NULL, payload BLOB NOT NULL
    );
"""


class LockedError(Exception):
    """The USB key must be present and correct to read the history."""


LOCKED_MESSAGE = "Saved history is currently unavailable."


def seed_image(db):
    image = memoryview(db.serialize())
    compressor = zlib.compressobj(level=1)
    # SQLite deserialize only accepts rollback-mode database headers. A backup
    # of a WAL database includes committed pages but can retain the WAL header.
    return (b"S" + compressor.compress(bytes(image[:18]) + b"\x01\x01")
            + compressor.compress(image[20:]) + compressor.flush())


class Vault:
    def __init__(self, path):
        self.path = path.resolve()
        self.uri = self.path.as_uri() + "?mode=rw"
        with self.connect() as db:
            pem, = db.execute("SELECT pem FROM public_key").fetchone()
        self.public = serialization.load_pem_public_key(pem)
        if not isinstance(self.public, rsa.RSAPublicKey) or self.public.key_size < 3072:
            raise ValueError("Unexpected vault public key.")

    @contextmanager
    def connect(self):
        with closing(sqlite3.connect(self.uri, uri=True, timeout=10)) as db:
            yield db

    def seal(self, data):
        key = Fernet.generate_key()
        return self.public.encrypt(key, ENVELOPE), Fernet(key).encrypt(data)

    def write(self, db, data):
        db.execute("INSERT INTO sealed_entries(wrapped_key,payload) VALUES (?,?)",
                   self.seal(data))

    def append_snapshot(self, started, reads, options, cutoff):
        data = b"J" + json.dumps(["snapshot", [started, reads, options, cutoff, True]]).encode()
        with self.connect() as db, db:
            self.write(db, data)

    def append_audit(self, action, details):
        stamp = datetime.now(timezone.utc).isoformat()
        data = b"J" + json.dumps(["audit", [stamp, action, details]]).encode()
        with self.connect() as db, db:
            self.write(db, data)

    def previews(self):
        with self.connect() as db:
            return db.execute("SELECT id,substr(payload,1,96) FROM sealed_entries ORDER BY id DESC LIMIT 12").fetchall()


class UnlockedHistory:
    """Replay polls and edits in order. The private key and readable view live in memory."""

    def __init__(self, vault, key_path, *, require_passphrase=False):
        self.vault, self.key_path = vault, key_path
        self.lock = threading.RLock()
        self.db = self.key = self.key_bytes = None
        self.last_id = 0
        self.require_passphrase = require_passphrase
        self.passphrase = None

    def unlock(self, passphrase):
        with self.lock:
            self.close()
            self.passphrase = passphrase.encode("utf-8")
            try:
                self.check_key()
            except LockedError:
                self.passphrase = None
                raise

    def close(self):
        with self.lock:
            if self.db is not None:
                self.db.close()
            self.db = self.key = self.key_bytes = None
            self.last_id = 0

    def read_key_file(self):
        with self.key_path.open("rb") as file:
            return file.read(16385)

    def check_key(self):
        try:
            material = self.read_key_file()
            if not material or len(material) > 16384:
                raise ValueError("Invalid key file size.")
            if material == self.key_bytes:
                return
            self.close()
            if self.require_passphrase and self.passphrase is None:
                raise ValueError("Vault passphrase unavailable.")
            key = serialization.load_pem_private_key(material, password=self.passphrase)
            if not isinstance(key, rsa.RSAPrivateKey) or key.public_key().public_numbers() != self.vault.public.public_numbers():
                raise ValueError("Key does not match the vault.")
        except (OSError, ValueError, TypeError):
            self.close()
            raise LockedError(LOCKED_MESSAGE) from None
        db = sqlite3.connect(":memory:", check_same_thread=False)
        try:
            db.execute("PRAGMA temp_store=MEMORY")
            db.execute("PRAGMA trusted_schema=OFF")
            siem_history.init_history(db)
        except Exception:
            db.close()
            raise
        self.db, self.key, self.key_bytes = db, key, material

    def require_current_key(self):
        try:
            if self.read_key_file() == self.key_bytes:
                return
        except OSError:
            pass
        self.close()
        raise LockedError(LOCKED_MESSAGE)

    def replay(self, journal):
        for identifier, wrapped, payload in journal.execute(
            "SELECT id,wrapped_key,payload FROM sealed_entries WHERE id>? ORDER BY id", (self.last_id,)
        ):
            self.require_current_key()
            try:
                data = Fernet(self.key.decrypt(wrapped, ENVELOPE)).decrypt(payload)
                if data.startswith(b"S"):
                    # Open the image as a source and copy it to a writable,
                    # growable in-memory database for replaying new polls.
                    with closing(sqlite3.connect(":memory:")) as snapshot:
                        snapshot.deserialize(zlib.decompress(data[1:]))
                        snapshot.backup(self.db)
                    siem_history.init_history(self.db)
                elif data.startswith(b"J"):
                    kind, args = json.loads(data[1:])
                    self.apply(kind, args, replaying=True)
                else:
                    raise ValueError("Unrecognized journal entry.")
            except (InvalidToken, ValueError, zlib.error, sqlite3.Error):
                self.close()
                raise LockedError("An encrypted history entry could not be opened.") from None
            self.last_id = identifier

    def apply(self, kind, args, replaying=False):
        if kind == "snapshot":
            siem_history.save_snapshot(self.db, *args)
        elif kind == "re550-clients":
            siem_re550.save_read(self.db, *args)
        elif kind == "audit":
            with self.db:
                siem_workbench.audit(self.db, *args)
        elif kind == "watch":
            target_kind, value, adding, expected, stamp = args
            result = siem_detections.change_watch(self.db, target_kind, value, adding, expected, stamp=stamp)
            with self.db:
                siem_workbench.audit(self.db, stamp, "Watchlist Edited", result)
            return result
        elif kind == "verdict":
            identifier, verdict, stamp = args
            siem_detections.review_alert(self.db, identifier, verdict, stamp=stamp)
            with self.db:
                siem_workbench.audit(self.db, stamp, "Alert Verdict Changed", f"Alert #{identifier} · {verdict}")
        elif kind == "workbench":
            action, fields, stamp = args
            return siem_workbench.revise(self.db, action, fields, stamp, replaying=replaying)
        else:
            raise ValueError("Unrecognized journal action.")

    @contextmanager
    def read_db(self):
        with self.lock, self.vault.connect() as journal:
            self.check_key()
            self.replay(journal)
            self.require_current_key()
            try:
                yield self.db
                self.require_current_key()
            finally:
                if self.db is not None:
                    self.db.rollback()

    def edit(self, kind, *args):
        args = (*args, datetime.now(timezone.utc).isoformat())
        with self.lock, self.vault.connect() as journal, journal:
            self.check_key()
            journal.execute("BEGIN IMMEDIATE")
            self.replay(journal)
            self.require_current_key()
            result = self.apply(kind, args)
            try:
                self.vault.write(journal, b"J" + json.dumps([kind, args]).encode())
                identifier = journal.execute("SELECT last_insert_rowid()").fetchone()[0]
                journal.commit()
            except Exception:
                self.close()
                raise
            self.last_id = identifier
            return result

    def checkpoint(self, interval=1440):
        with self.lock, self.vault.connect() as journal:
            oldest, latest = journal.execute("SELECT min(id),max(id) FROM sealed_entries").fetchone()
            if oldest is None or latest - oldest < interval:
                return
            self.check_key()
            journal.execute("PRAGMA secure_delete=ON")
            with journal:
                journal.execute("BEGIN IMMEDIATE")
                self.replay(journal)
                self.require_current_key()
                wrapped, payload = self.vault.seal(seed_image(self.db))
                self.require_current_key()
                journal.execute("UPDATE sealed_entries SET wrapped_key=?,payload=? WHERE id=?",
                                (wrapped, payload, self.last_id))
                journal.execute("DELETE FROM sealed_entries WHERE id<?", (self.last_id,))

    def clear_history(self, **options):
        from siem_storage import clear_records, reclaim_space

        with self.lock, self.vault.connect() as journal:
            self.check_key()
            journal.execute("PRAGMA secure_delete=ON")
            with journal:
                journal.execute("BEGIN IMMEDIATE")
                self.replay(journal)
                self.require_current_key()
                with closing(sqlite3.connect(":memory:")) as retained:
                    retained.execute("PRAGMA temp_store=MEMORY")
                    self.db.backup(retained)
                    clear_records(retained, **options)
                    self.vault.write(journal, seed_image(retained))
                journal.execute("DELETE FROM sealed_entries WHERE id<last_insert_rowid()")
                self.require_current_key()
            self.close()
            return reclaim_space(journal)

    def monitor(self, stop):
        # Keep the view caught up only while the USB key is present.
        while not stop.wait(1):
            try:
                with self.read_db():
                    pass
                self.checkpoint()
            except (LockedError, sqlite3.Error):
                self.close()


def create_vault(path, private, source=None):
    pem = private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    if source is not None and not source.is_file():
        raise FileNotFoundError("Existing database was not found.")
    # Exclusive creation guards against overwriting any existing file.
    with path.open("xb"):
        pass
    try:
        with closing(sqlite3.connect(path)) as db, db:
            db.executescript(SCHEMA)
            db.execute("INSERT INTO public_key VALUES (?)", (pem,))
            if source is not None:
                uri = source.resolve().as_uri() + "?mode=ro"
                with closing(sqlite3.connect(uri, uri=True)) as source_db, closing(sqlite3.connect(":memory:")) as memory:
                    source_db.backup(memory)
                    seed = seed_image(memory)
                key = Fernet.generate_key()
                db.execute("INSERT INTO sealed_entries(wrapped_key,payload) VALUES (?,?)",
                           (private.public_key().encrypt(key, ENVELOPE), Fernet(key).encrypt(seed)))
    except Exception:
        path.unlink()
        raise


def initialize(path, key_path, source=None):
    if path.exists() or key_path.exists():
        raise FileExistsError("Choose a new vault and a new USB key filename.")
    private = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    create_vault(path, private, source)
    try:
        with key_path.open("xb") as file:
            file.write(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()))
    except Exception:
        path.unlink()
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("vault", type=Path, help="New encrypted SQLite database path")
    parser.add_argument("usb_key", type=Path, help="New private-key file on the USB drive")
    parser.add_argument("--import-db", type=Path, help="Copy an existing database into the vault")
    args = parser.parse_args()
    if os.name == "nt":
        root = args.usb_key.resolve().anchor
        if ctypes.windll.kernel32.GetDriveTypeW(root) != 2 or not Path(root).is_dir():
            parser.error("The private key destination must be on a ready removable USB drive.")
    initialize(args.vault, args.usb_key, args.import_db)
    print("Encrypted vault initialized. The source database is still available.")


if __name__ == "__main__":
    main()
