"""SQLite baseline and spoof alert persistence."""

from __future__ import annotations

import sqlite3
from datetime import datetime
from pathlib import Path

from arp_spoof_detector.models import ArpEntry, SpoofAlert


class ArpStorage:
    """Stores known trusted IP->MAC bindings, pinned entries, and spoof alerts."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS arp_bindings (
                    ip TEXT PRIMARY KEY,
                    mac TEXT NOT NULL,
                    interface TEXT NOT NULL,
                    vendor TEXT NOT NULL,
                    pinned INTEGER NOT NULL DEFAULT 0,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS spoof_alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    severity TEXT NOT NULL,
                    alert_type TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    expected_mac TEXT,
                    observed_mac TEXT NOT NULL,
                    message TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def get_binding(self, ip: str) -> tuple[str, bool] | None:
        """Return `(mac, pinned)` for a known IP or None if unseen."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT mac, pinned FROM arp_bindings WHERE ip = ?",
                (ip,),
            ).fetchone()
        if row is None:
            return None
        return row["mac"], bool(row["pinned"])

    def upsert_binding(self, entry: ArpEntry, pinned: bool = False) -> None:
        """Record or refresh an IP->MAC mapping."""
        ts = entry.observed_at.isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO arp_bindings (ip, mac, interface, vendor, pinned, first_seen, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    mac = excluded.mac,
                    interface = excluded.interface,
                    vendor = excluded.vendor,
                    pinned = MAX(arp_bindings.pinned, excluded.pinned),
                    last_seen = excluded.last_seen
                """,
                (
                    entry.ip,
                    entry.mac,
                    entry.interface,
                    entry.vendor,
                    1 if pinned else 0,
                    ts,
                    ts,
                ),
            )

    def count_ips_for_mac(self, mac: str) -> int:
        """Return distinct IP addresses currently mapped to a given MAC."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM arp_bindings WHERE mac = ?",
                (mac,),
            ).fetchone()
        return int(row["cnt"]) if row else 0

    def list_bindings(self) -> list[dict[str, object]]:
        """List all tracked IP->MAC mappings."""
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM arp_bindings ORDER BY ip").fetchall()
        return [dict(r) for r in rows]

    def save_alert(self, alert: SpoofAlert) -> SpoofAlert:
        """Insert a SpoofAlert into history."""
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO spoof_alerts
                    (severity, alert_type, ip, expected_mac, observed_mac, message, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.severity,
                    alert.alert_type,
                    alert.ip,
                    alert.expected_mac,
                    alert.observed_mac,
                    alert.message,
                    alert.created_at.isoformat(),
                ),
            )
            alert.id = cur.lastrowid
        return alert

    def list_alerts(self, limit: int = 50) -> list[SpoofAlert]:
        """List recent spoof alerts."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM spoof_alerts ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            SpoofAlert(
                id=r["id"],
                severity=r["severity"],
                alert_type=r["alert_type"],
                ip=r["ip"],
                expected_mac=r["expected_mac"],
                observed_mac=r["observed_mac"],
                message=r["message"],
                created_at=datetime.fromisoformat(r["created_at"]),
            )
            for r in rows
        ]
