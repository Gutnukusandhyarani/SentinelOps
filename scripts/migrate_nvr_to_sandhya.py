#!/usr/bin/env python3
"""Safe, repeatable import of the NVR cloud export into Sandhya's existing SQLite DB.

Dry-run is the default. Use --apply only after reviewing the generated report.
Raw export files and reports should remain outside Git.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sentinelops.provenance import ensure_provenance_schema, event_fingerprint  # noqa: E402

EVENT_COLUMNS = (
    "timestamp", "host", "source", "product", "category", "action", "outcome",
    "severity", "message", "source_ip", "user", "process", "event_id",
)
BATCH_ID = "nvr-supabase-export-2026-12-16"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def parse_timestamp(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True
    except ValueError:
        return False


def canonical_raw(value: Any) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value or "{}")
        except json.JSONDecodeError:
            return value
    return value if value is not None else {}


def map_event(record: dict[str, Any]) -> dict[str, Any]:
    mapped = {key: (None if record.get(key) is None else str(record.get(key))) for key in EVENT_COLUMNS}
    mapped["raw_json"] = canonical_raw(record.get("raw_json"))
    return mapped


def load_source(source_dir: Path) -> tuple[dict, list[dict], list[dict], dict]:
    manifest_path = source_dir / "manifest.json"
    events_path = source_dir / "events.jsonl"
    alerts_path = source_dir / "alerts.json"
    for path in (manifest_path, events_path, alerts_path):
        if not path.is_file():
            raise FileNotFoundError(f"Required source file is missing: {path}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if str(manifest.get("source_device", "")).upper() != "NVR":
        raise ValueError("The export manifest does not identify NVR as the source device.")
    if str(manifest.get("intended_destination_device", "")).casefold() != "sandhya":
        raise ValueError("The export manifest destination is not Sandhya.")

    events: list[dict] = []
    invalid_events: list[dict] = []
    for line_number, line in enumerate(events_path.read_text(encoding="utf-8-sig").splitlines(), 1):
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
            if not isinstance(raw, dict):
                raise ValueError("record is not a JSON object")
            mapped = map_event(raw)
            if not raw.get("id"):
                raise ValueError("missing source cloud row ID")
            if not parse_timestamp(mapped.get("timestamp")):
                raise ValueError("missing or invalid original timestamp")
            if str(mapped.get("host") or "").upper() != "NVR":
                raise ValueError("host attribution is not NVR")
            if not mapped.get("event_id"):
                raise ValueError("missing event_id")
            mapped["source_record_id"] = str(raw["id"])
            mapped["fingerprint"] = event_fingerprint(mapped)
            mapped["source_record"] = raw
            events.append(mapped)
        except Exception as exc:
            invalid_events.append({"line": line_number, "reason": str(exc)})

    alerts_raw = json.loads(alerts_path.read_text(encoding="utf-8"))
    if not isinstance(alerts_raw, list):
        raise ValueError("alerts.json must contain a JSON array")
    alerts: list[dict] = []
    invalid_alerts: list[dict] = []
    for index, record in enumerate(alerts_raw, 1):
        try:
            if not isinstance(record, dict):
                raise ValueError("alert is not a JSON object")
            if not record.get("id") or not record.get("rule_id") or not record.get("fingerprint"):
                raise ValueError("missing source alert ID, rule ID, or fingerprint")
            if not parse_timestamp(record.get("timestamp")):
                raise ValueError("missing or invalid original alert timestamp")
            if str(record.get("host") or "").upper() != "NVR":
                raise ValueError("alert host attribution is not NVR")
            alerts.append(record)
        except Exception as exc:
            invalid_alerts.append({"item": index, "reason": str(exc)})

    file_meta = {
        name: {"bytes": path.stat().st_size, "sha256": sha256_file(path)}
        for name, path in (
            ("manifest.json", manifest_path),
            ("events.jsonl", events_path),
            ("alerts.json", alerts_path),
        )
    }
    return manifest, events, alerts, {
        "files": file_meta,
        "invalid_events": invalid_events,
        "invalid_alerts": invalid_alerts,
        "raw_event_lines": sum(1 for line in events_path.read_text(encoding="utf-8-sig").splitlines() if line.strip()),
    }


def connect_db(path: Path) -> sqlite3.Connection:
    if not path.is_file():
        raise FileNotFoundError(f"Destination database does not exist: {path}")
    conn = sqlite3.connect(path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def event_row_fingerprint(row: sqlite3.Row) -> str:
    return event_fingerprint(dict(row))


def existing_duplicate_count(conn: sqlite3.Connection) -> int:
    rows = conn.execute(
        "SELECT timestamp,host,source,product,category,action,outcome,severity,message,"
        "source_ip,user,process,event_id,raw_json FROM events ORDER BY id"
    ).fetchall()
    counts: dict[str, int] = {}
    for row in rows:
        fp = event_row_fingerprint(row)
        counts[fp] = counts.get(fp, 0) + 1
    return sum(count - 1 for count in counts.values() if count > 1)


def classify_events(conn: sqlite3.Connection, source_events: list[dict]) -> dict:
    columns = {row[1] for row in conn.execute("PRAGMA table_info(events)")}
    has_provenance = {"source_device", "source_record_id"} <= columns
    existing_rows = conn.execute("SELECT * FROM events ORDER BY id").fetchall()
    by_source_id: dict[tuple[str, str], sqlite3.Row] = {}
    by_fingerprint: dict[str, sqlite3.Row] = {}
    by_windows_id: dict[tuple[str, str, str], sqlite3.Row] = {}

    for row in existing_rows:
        data = dict(row)
        fp = data.get("event_fingerprint") or event_row_fingerprint(row)
        if not data.get("is_duplicate", 0):
            by_fingerprint.setdefault(fp, row)
        if has_provenance and data.get("source_device") and data.get("source_record_id"):
            by_source_id[(str(data["source_device"]), str(data["source_record_id"]))] = row
        raw = canonical_raw(data.get("raw_json"))
        record_id = raw.get("RecordId") if isinstance(raw, dict) else None
        channel = raw.get("Channel") if isinstance(raw, dict) else None
        if data.get("host") and record_id is not None and channel:
            by_windows_id[(str(data["host"]), str(channel), str(record_id))] = row

    eligible, duplicates, conflicts = [], [], []
    seen_source_ids: set[str] = set()
    seen_fingerprints: set[str] = set()
    for item in source_events:
        source_id = item["source_record_id"]
        if source_id in seen_source_ids:
            conflicts.append({"source_record_id": source_id, "reason": "duplicate source row ID inside export"})
            continue
        seen_source_ids.add(source_id)
        fp = item["fingerprint"]
        if fp in seen_fingerprints:
            duplicates.append({"source_record_id": source_id, "reason": "duplicate payload within source export"})
            continue
        seen_fingerprints.add(fp)

        prior_source = by_source_id.get(("NVR", source_id))
        if prior_source:
            prior_fp = dict(prior_source).get("event_fingerprint") or event_row_fingerprint(prior_source)
            if prior_fp == fp:
                duplicates.append({"source_record_id": source_id, "reason": "same NVR source ID already imported"})
            else:
                conflicts.append({"source_record_id": source_id, "reason": "NVR source ID exists with different content"})
            continue

        raw = item["raw_json"]
        record_id = raw.get("RecordId") if isinstance(raw, dict) else None
        channel = raw.get("Channel") if isinstance(raw, dict) else None
        prior_windows = by_windows_id.get(("NVR", str(channel), str(record_id))) if record_id is not None and channel else None
        if prior_windows:
            prior_fp = dict(prior_windows).get("event_fingerprint") or event_row_fingerprint(prior_windows)
            if prior_fp == fp:
                duplicates.append({"source_record_id": source_id, "reason": "matching NVR Windows RecordId already present"})
            else:
                conflicts.append({"source_record_id": source_id, "reason": "Windows RecordId collision with different content"})
            continue

        prior_fp_row = by_fingerprint.get(fp)
        if prior_fp_row:
            duplicates.append({"source_record_id": source_id, "reason": "identical event payload already present"})
            continue
        eligible.append(item)

    return {
        "eligible": eligible,
        "duplicates": duplicates,
        "conflicts": conflicts,
        "destination_rows": len(existing_rows),
        "destination_duplicate_rows": existing_duplicate_count(conn),
    }


def alert_signature(alert: dict) -> str:
    payload = {
        key: alert.get(key)
        for key in ("rule_id", "title", "severity", "timestamp", "host", "entity", "description", "status", "notes")
    }
    payload["evidence"] = canonical_raw(alert.get("evidence"))
    return hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()


def classify_alerts(conn: sqlite3.Connection, source_alerts: list[dict]) -> dict:
    columns = {row[1] for row in conn.execute("PRAGMA table_info(alerts)")}
    has_provenance = {"source_device", "source_record_id"} <= columns
    existing = conn.execute("SELECT * FROM alerts").fetchall()
    by_source_id: dict[tuple[str, str], sqlite3.Row] = {}
    by_fingerprint: dict[str, sqlite3.Row] = {}
    for row in existing:
        data = dict(row)
        if has_provenance and data.get("source_device") and data.get("source_record_id"):
            by_source_id[(str(data["source_device"]), str(data["source_record_id"]))] = row
        if data.get("fingerprint"):
            by_fingerprint[str(data["fingerprint"])] = row

    eligible, duplicates, conflicts = [], [], []
    for alert in source_alerts:
        source_id = str(alert["id"])
        prior_source = by_source_id.get(("NVR", source_id))
        if prior_source:
            if str(dict(prior_source).get("fingerprint") or "") == str(alert["fingerprint"]):
                duplicates.append({"source_record_id": source_id, "reason": "same NVR alert source ID already imported"})
            else:
                conflicts.append({"source_record_id": source_id, "reason": "NVR alert source ID exists with different content"})
            continue
        prior_fp = by_fingerprint.get(str(alert["fingerprint"]))
        if prior_fp:
            data = dict(prior_fp)
            same = (
                data.get("rule_id") == alert.get("rule_id")
                and data.get("title") == alert.get("title")
                and data.get("severity") == alert.get("severity")
                and data.get("timestamp") == alert.get("timestamp")
                and data.get("host") == alert.get("host")
                and canonical_raw(data.get("evidence")) == canonical_raw(alert.get("evidence"))
            )
            if same:
                duplicates.append({"source_record_id": source_id, "reason": "matching alert fingerprint already present"})
            else:
                conflicts.append({"source_record_id": source_id, "reason": "alert fingerprint collision with different content"})
            continue
        eligible.append(alert)
    return {"eligible": eligible, "duplicates": duplicates, "conflicts": conflicts}


def create_backup(db_path: Path, backup_dir: Path) -> dict:
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    destination = backup_dir / f"sandhya_pre_nvr_import_{stamp}.sqlite"
    if destination.exists():
        raise FileExistsError(destination)
    source = connect_db(db_path)
    target = sqlite3.connect(destination)
    try:
        source.backup(target, pages=256, sleep=0.1)
        target.commit()
        integrity = target.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            raise RuntimeError(f"Backup integrity check failed: {integrity}")
    finally:
        target.close()
        source.close()
    return {"path": str(destination), "bytes": destination.stat().st_size, "sha256": sha256_file(destination), "integrity": integrity}


def exact_alert_event_link(alert: dict, source_events: list[dict]) -> str | None:
    evidence = canonical_raw(alert.get("evidence"))
    event_id = evidence.get("event_id") if isinstance(evidence, dict) else None
    matches = [
        item for item in source_events
        if item.get("host") == alert.get("host")
        and item.get("timestamp") == alert.get("timestamp")
        and str(item.get("event_id")) == str(event_id)
    ]
    return matches[0]["source_record_id"] if len(matches) == 1 else None


def build_report(manifest: dict, events: list[dict], alerts: list[dict], source_meta: dict,
                 event_plan: dict, alert_plan: dict, db_path: Path, batch_id: str) -> dict:
    return {
        "mode": "dry-run",
        "batch_id": batch_id,
        "source_device": "NVR",
        "destination_device": "Sandhya",
        "source_manifest": manifest,
        "source_files": source_meta["files"],
        "source_event_lines": source_meta["raw_event_lines"],
        "source_events": len(events) + len(source_meta["invalid_events"]),
        "valid_events": len(events),
        "invalid_events": source_meta["invalid_events"],
        "eligible_events": len(event_plan["eligible"]),
        "already_present_events": len(event_plan["duplicates"]),
        "conflicting_events": event_plan["conflicts"],
        "destination_event_rows_before": event_plan["destination_rows"],
        "destination_duplicate_rows_retained": event_plan["destination_duplicate_rows"],
        "source_alerts": len(alerts) + len(source_meta["invalid_alerts"]),
        "valid_alerts": len(alerts),
        "invalid_alerts": source_meta["invalid_alerts"],
        "eligible_alerts": len(alert_plan["eligible"]),
        "already_present_alerts": len(alert_plan["duplicates"]),
        "conflicting_alerts": alert_plan["conflicts"],
        "exact_alert_event_links": [
            {"alert_source_record_id": str(a["id"]), "event_source_record_id": exact_alert_event_link(a, events)}
            for a in alerts
        ],
        "destination_database": str(db_path),
    }


def apply_import(db_path: Path, source_events: list[dict], source_alerts: list[dict],
                 batch_id: str, manifest_sha: str, report: dict, backup_dir: Path) -> dict:
    backup = create_backup(db_path, backup_dir)
    conn = connect_db(db_path)
    imported_events = matched_events = skipped_events = imported_alerts = matched_alerts = skipped_alerts = 0
    conflicts: list[dict] = []
    imported_at = datetime.now(timezone.utc).isoformat()
    try:
        ensure_provenance_schema(conn)
        event_plan = classify_events(conn, source_events)
        alert_plan = classify_alerts(conn, source_alerts)
        conflicts.extend(event_plan["conflicts"])
        conflicts.extend(alert_plan["conflicts"])
        if conflicts:
            raise RuntimeError(f"Import stopped because {len(conflicts)} source conflicts were found.")
        conn.execute("BEGIN IMMEDIATE")

        for item in source_events:
            source_id = item["source_record_id"]
            fp = item["fingerprint"]
            prior = conn.execute(
                "SELECT id,source_device,source_record_id FROM events "
                "WHERE event_fingerprint=? AND is_duplicate=0 LIMIT 1", (fp,)
            ).fetchone()
            if prior:
                conn.execute(
                    "UPDATE events SET source_device='NVR',source_record_id=?,record_origin='pre_existing_match',"
                    "imported_at=?,import_batch_id=? WHERE id=?",
                    (source_id, imported_at, batch_id, prior["id"])
                )
                matched_events += 1
                continue
            raw_json = json.dumps(item["raw_json"], ensure_ascii=False, separators=(",", ":"))
            conn.execute("""
                INSERT INTO events(
                    timestamp,host,source,product,category,action,outcome,severity,message,
                    source_ip,user,process,event_id,raw_json,source_device,record_origin,
                    source_record_id,imported_at,import_batch_id,event_fingerprint,is_duplicate
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0)
            """, (
                item["timestamp"], item["host"], item["source"], item["product"], item["category"],
                item["action"], item["outcome"], item["severity"], item["message"], item["source_ip"],
                item["user"], item["process"], item["event_id"], raw_json, "NVR", "historical_import",
                source_id, imported_at, batch_id, fp
            ))
            imported_events += 1

        for alert in source_alerts:
            source_id = str(alert["id"])
            linked_event = exact_alert_event_link(alert, source_events)
            prior = conn.execute("SELECT id,fingerprint FROM alerts WHERE fingerprint=? LIMIT 1",
                                 (alert["fingerprint"],)).fetchone()
            if prior:
                conn.execute(
                    "UPDATE alerts SET source_device='NVR',source_record_id=?,record_origin='pre_existing_match',"
                    "imported_at=?,import_batch_id=?,source_event_record_id=? WHERE id=?",
                    (source_id, imported_at, batch_id, linked_event, prior["id"])
                )
                matched_alerts += 1
                continue
            conn.execute("""
                INSERT INTO alerts(
                    rule_id,title,severity,timestamp,host,entity,description,evidence,status,notes,
                    fingerprint,source_device,record_origin,source_record_id,imported_at,import_batch_id,
                    source_event_record_id
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                alert["rule_id"], alert["title"], alert["severity"], alert["timestamp"], alert["host"],
                alert.get("entity"), alert.get("description"), json.dumps(alert.get("evidence") or {}, ensure_ascii=False),
                alert.get("status", "new"), alert.get("notes", ""), alert["fingerprint"], "NVR",
                "historical_import", source_id, imported_at, batch_id, linked_event
            ))
            imported_alerts += 1

        conn.execute("""
            CREATE TABLE IF NOT EXISTS migration_batches (
                batch_id TEXT PRIMARY KEY,
                source_device TEXT NOT NULL,
                destination_device TEXT NOT NULL,
                manifest_sha256 TEXT NOT NULL,
                imported_at TEXT NOT NULL,
                imported_events INTEGER NOT NULL,
                matched_events INTEGER NOT NULL,
                imported_alerts INTEGER NOT NULL,
                matched_alerts INTEGER NOT NULL
            )
        """)
        conn.execute("""
            INSERT INTO migration_batches(
                batch_id,source_device,destination_device,manifest_sha256,imported_at,
                imported_events,matched_events,imported_alerts,matched_alerts
            ) VALUES(?,?,?,?,?,?,?,?,?)
            ON CONFLICT(batch_id) DO UPDATE SET
                manifest_sha256=excluded.manifest_sha256,
                imported_at=excluded.imported_at,
                imported_events=excluded.imported_events,
                matched_events=excluded.matched_events,
                imported_alerts=excluded.imported_alerts,
                matched_alerts=excluded.matched_alerts
        """, (batch_id, "NVR", "Sandhya", manifest_sha, imported_at,
              imported_events, matched_events, imported_alerts, matched_alerts))
        conn.commit()
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        totals = {
            table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in ("events", "alerts", "fim_baseline")
        }
        unique_events = conn.execute(
            "SELECT COUNT(*) FROM events WHERE COALESCE(is_duplicate,0)=0"
        ).fetchone()[0]
        retained_duplicate_rows = conn.execute(
            "SELECT COUNT(*) FROM events WHERE is_duplicate=1"
        ).fetchone()[0]
        final_report = dict(report)
        final_report.update({
            "mode": "applied",
            "backup": backup,
            "imported_events": imported_events,
            "matched_existing_events": matched_events,
            "skipped_source_events": skipped_events,
            "imported_alerts": imported_alerts,
            "matched_existing_alerts": matched_alerts,
            "skipped_source_alerts": skipped_alerts,
            "destination_counts_after": totals,
            "unique_events_visible_to_dashboard": unique_events,
            "duplicate_rows_retained_not_deleted": retained_duplicate_rows,
            "sqlite_integrity_after": integrity,
            "imported_at": imported_at,
        })
        if integrity != "ok":
            raise RuntimeError(f"Destination integrity check failed after import: {integrity}")
        return final_report
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Idempotently migrate NVR SentinelOps history into Sandhya SQLite.")
    parser.add_argument("--source-dir", required=True, help="Directory containing manifest.json, events.jsonl and alerts.json")
    parser.add_argument("--db", default="data/sentinelops.db", help="Existing Sandhya SQLite destination")
    parser.add_argument("--backup-dir", help="Backup directory used with --apply")
    parser.add_argument("--report", help="Path for the JSON migration report")
    parser.add_argument("--batch-id", default=BATCH_ID)
    parser.add_argument("--apply", action="store_true", help="Apply after validation; without this flag the command is dry-run only")
    args = parser.parse_args()

    source_dir = Path(args.source_dir).expanduser().resolve()
    db_path = Path(args.db).expanduser().resolve()
    backup_dir = Path(args.backup_dir).expanduser().resolve() if args.backup_dir else source_dir
    report_path = Path(args.report).expanduser().resolve() if args.report else source_dir / "migration-report.json"

    manifest, events, alerts, source_meta = load_source(source_dir)
    conn = connect_db(db_path)
    try:
        event_plan = classify_events(conn, events)
        alert_plan = classify_alerts(conn, alerts)
        report = build_report(manifest, events, alerts, source_meta, event_plan, alert_plan, db_path, args.batch_id)
    finally:
        conn.close()

    manifest_sha = source_meta["files"]["manifest.json"]["sha256"]
    report["mode"] = "dry-run"
    report["source_conflicts"] = event_plan["conflicts"] + alert_plan["conflicts"]
    report["dry_run_only"] = not args.apply

    if args.apply:
        if source_meta["invalid_events"] or source_meta["invalid_alerts"]:
            raise RuntimeError("Import refused: source contains invalid event or alert records.")
        if event_plan["conflicts"] or alert_plan["conflicts"]:
            raise RuntimeError("Import refused: source conflicts require manual review.")
        report = apply_import(db_path, events, alerts, args.batch_id, manifest_sha, report, backup_dir)

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"Report written to: {report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
