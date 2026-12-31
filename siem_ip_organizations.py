"""Import and query a local IPtoASN address-to-organization database."""

import argparse
from contextlib import closing
import gzip
import ipaddress
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory


DATABASE_NAME = "siem_ip_organizations.db"


def public_ip(value):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if getattr(address, "scope_id", None):
        return None
    address = getattr(address, "ipv4_mapped", None) or address
    if not address.is_global or address.is_multicast or address.is_reserved:
        return None
    return address


def database_rows(source):
    with gzip.open(source, "rt", encoding="utf-8") as rows:
        for line in rows:
            first, last, number, _, organization = line.rstrip("\r\n").split("\t", 4)
            if number == "0" or not organization:
                continue
            start, end = ipaddress.ip_address(first), ipaddress.ip_address(last)
            if start.version != end.version or start > end:
                raise ValueError("The source contains an invalid IP range.")
            yield start.version, start.packed, end.packed, int(number), organization


def build_database(source, destination):
    with TemporaryDirectory(dir=destination.parent) as folder:
        pending = Path(folder) / destination.name
        with closing(sqlite3.connect(pending)) as db, db:
            db.execute("""
                CREATE TABLE ranges (
                    version INTEGER NOT NULL, start_ip BLOB NOT NULL, end_ip BLOB NOT NULL,
                    asn INTEGER NOT NULL, organization TEXT NOT NULL,
                    PRIMARY KEY (version,start_ip)
                ) WITHOUT ROWID
            """)
            db.executemany("INSERT INTO ranges VALUES (?,?,?,?,?)", database_rows(source))
            if not db.execute("SELECT 1 FROM ranges LIMIT 1").fetchone():
                raise ValueError("The source contains no routed IP ranges.")
        pending.replace(destination)


def lookup_organizations(path, values):
    if not path.is_file():
        return {}
    result = {}
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        for value in dict.fromkeys(values):
            address = public_ip(value)
            if address is None:
                continue
            row = db.execute("""
                SELECT end_ip,asn,organization FROM ranges
                WHERE version=? AND start_ip<=? ORDER BY start_ip DESC LIMIT 1
            """, (address.version, address.packed)).fetchone()
            if row and address.packed <= row[0]:
                result[value] = {"asn": row[1], "organization": row[2]}
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="Downloaded ip2asn-combined.tsv.gz")
    parser.add_argument("--destination", type=Path, default=Path(__file__).with_name(DATABASE_NAME))
    args = parser.parse_args()
    build_database(args.source, args.destination.resolve())
    print(f"Built {args.destination}.")
