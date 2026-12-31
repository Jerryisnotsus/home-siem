import asyncio
import json
import sqlite3
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from pathlib import Path

from att_gateway import ATTGatewayClient

DB = Path(__file__).with_name("att_gateway.db")


def encode(value):
    if is_dataclass(value):
        return asdict(value)
    if isinstance(value, datetime):
        return value.isoformat()
    raise TypeError(f"Unsupported value: {type(value).__name__}")


async def main():
    with sqlite3.connect(DB) as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS router_samples (
                id INTEGER PRIMARY KEY,
                collected_at TEXT NOT NULL,
                feed TEXT NOT NULL,
                payload TEXT NOT NULL
            )
        """)

        while True:
            try:
                async with ATTGatewayClient(
                    host="192.168.1.254", password=""
                ) as gateway:
                    feeds = {
                        "firewall": gateway.get_firewall_log,
                        "devices": gateway.get_device_list,
                        "broadband": gateway.get_broadband_stats,
                    }
                    for name, fetch in feeds.items():
                        try:
                            data = await asyncio.wait_for(fetch(), timeout=8)
                            payload = json.dumps(data, default=encode)
                            timestamp = datetime.now(timezone.utc).isoformat()
                            with db:
                                db.execute(
                                    "INSERT INTO router_samples "
                                    "(collected_at, feed, payload) VALUES (?, ?, ?)",
                                    (timestamp, name, payload),
                                )
                            print(f"{timestamp} {name}: saved", flush=True)
                        except Exception as error:
                            print(f"{name}: {type(error).__name__}: {error}", flush=True)
            except Exception as error:
                print(f"Gateway: {type(error).__name__}: {error}", flush=True)

            await asyncio.sleep(30)


if __name__ == "__main__":
    raise SystemExit("Legacy poller unavailable in Step 1. Run python siem_history.py from the SIEM folder.")
