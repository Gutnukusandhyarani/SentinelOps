"""Provenance and stable deduplication helpers for SentinelOps records."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any

EVENT_FIELDS = (
    "timestamp", "host", "source", "product", "category", "action", "outcome",
    "severity", "message", "source_ip", "user", "process", "event_id",
)


def _raw_object(value: Any) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value or "{}")
        except json.JSONDecodeError:
            return value
    return value if value is not None else {}


def event_fingerprint(values: dict[str, Any]) -> str:
    """Hash normalized event fields and canonical raw evidence, not the local row ID."""
    payload = {key: (None if values.get(key) is None else str(values.get(key))) for key in EVENT_FIELDS}
    payload["raw_json"] = _raw_object(values.get("raw_json", values.get("raw")))
    canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def event_fingerprint_from_row(row: sqlite3.Row | dict[str, Any]) -> str:
    return event_fingerprint(dict(row))


def ensure_provenance_schema(conn: sqlite3.Connection) -> dict[str, int]:
    """Add provenance fields and reconcile exact duplicates without deleting records."""
    conn.execute("""
        CREATE TABLE IF NOT EXISTS sentinelops_schema_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
    """)
    current = conn.execute(
        "SELECT value FROM sentinelops_schema_meta WHERE key='provenance_schema'"
    ).fetchone()
    if current and int(current[0]) >= 1:
        pending = conn.execute(
            "SELECT COUNT(*) FROM events WHERE event_fingerprint IS NULL"
        ).fetchone()[0]
        if pending == 0:
            return {"backfilled": 0, "duplicates_marked": 0}

    conn.execute("BEGIN IMMEDIATE")
    try:
        def add_columns(table: str, columns: dict[str, str]) -> None:
            existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
            for name, definition in columns.items():
                if name not in existing:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")

        add_columns("events", {
            "source_device": "TEXT",
            "record_origin": "TEXT NOT NULL DEFAULT 'pre_migration'",
            "source_record_id": "TEXT",
            "imported_at": "TEXT",
            "import_batch_id": "TEXT",
            "event_fingerprint": "TEXT",
            "is_duplicate": "INTEGER NOT NULL DEFAULT 0",
            "duplicate_of_id": "INTEGER",
        })
        add_columns("alerts", {
            "source_device": "TEXT",
            "record_origin": "TEXT NOT NULL DEFAULT 'pre_migration'",
            "source_record_id": "TEXT",
            "imported_at": "TEXT",
            "import_batch_id": "TEXT",
            "source_event_record_id": "TEXT",
        })

        conn.execute("UPDATE events SET source_device=host WHERE source_device IS NULL")
        conn.execute("UPDATE alerts SET source_device=host WHERE source_device IS NULL")

        rows = conn.execute(
            "SELECT id,timestamp,host,source,product,category,action,outcome,severity,"
            "message,source_ip,user,process,event_id,raw_json,event_fingerprint,"
            "COALESCE(is_duplicate,0) AS is_duplicate,duplicate_of_id "
            "FROM events ORDER BY id"
        ).fetchall()

        groups: dict[str, list[sqlite3.Row]] = {}
        backfilled = 0
        for row in rows:
            fp = event_fingerprint_from_row(row)
            if row["event_fingerprint"] is None:
                backfilled += 1
            groups.setdefault(fp, []).append(row)

        duplicates_marked = 0
        for fp, group in groups.items():
            # Preserve an already indexed canonical row whenever possible.
            indexed_canonicals = [
                row for row in group
                if row["event_fingerprint"] == fp and not row["is_duplicate"]
            ]
            non_duplicate_rows = [row for row in group if not row["is_duplicate"]]
            canonical_pool = indexed_canonicals or non_duplicate_rows or group
            canonical_id = min(int(row["id"]) for row in canonical_pool)

            # Mark every non-canonical row first. This removes it from the partial
            # unique index before assigning a fingerprint that may match its canonical.
            for row in group:
                row_id = int(row["id"])
                if row_id == canonical_id:
                    continue
                if (not row["is_duplicate"] or row["duplicate_of_id"] != canonical_id
                        or row["event_fingerprint"] != fp):
                    duplicates_marked += 1
                conn.execute(
                    "UPDATE events SET event_fingerprint=?,is_duplicate=1,duplicate_of_id=? WHERE id=?",
                    (fp, canonical_id, row_id),
                )

            # Only after duplicates are excluded from the index do we update the
            # canonical fingerprint and clear any stale duplicate marker.
            conn.execute(
                "UPDATE events SET event_fingerprint=?,is_duplicate=0,duplicate_of_id=NULL WHERE id=?",
                (fp, canonical_id),
            )

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_events_source_device
            ON events(source_device, timestamp)
        """)
        conn.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS ux_events_canonical_fingerprint
            ON events(event_fingerprint)
            WHERE is_duplicate=0 AND event_fingerprint IS NOT NULL
        """)
        conn.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS ux_events_source_record
            ON events(source_device, source_record_id)
            WHERE source_record_id IS NOT NULL AND source_device IS NOT NULL
        """)
        conn.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS ux_alerts_source_record
            ON alerts(source_device, source_record_id)
            WHERE source_record_id IS NOT NULL AND source_device IS NOT NULL
        """)
        conn.execute("""
            CREATE TRIGGER IF NOT EXISTS trg_events_source_device
            AFTER INSERT ON events WHEN NEW.source_device IS NULL
            BEGIN
              UPDATE events SET source_device=NEW.host WHERE id=NEW.id;
            END
        """)
        conn.execute("""
            CREATE TRIGGER IF NOT EXISTS trg_alerts_source_device
            AFTER INSERT ON alerts WHEN NEW.source_device IS NULL
            BEGIN
              UPDATE alerts SET source_device=NEW.host WHERE id=NEW.id;
            END
        """)
        conn.execute("""
            INSERT INTO sentinelops_schema_meta(key,value)
            VALUES('provenance_schema','1')
            ON CONFLICT(key) DO UPDATE SET value=excluded.value
        """)
        conn.commit()
        return {"backfilled": backfilled, "duplicates_marked": duplicates_marked}
    except Exception:
        conn.rollback()
        raise
