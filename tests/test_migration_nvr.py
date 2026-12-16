from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

from sentinelops.store import Store

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import migrate_nvr_to_sandhya as migration


class NVRMigrationTests(unittest.TestCase):
    def test_import_preserves_provenance_and_second_run_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.mkdir()
            db_path = root / "sandhya.db"
            backup_dir = root / "backups"

            timestamp = "2026-11-19T08:41:45.0972298+05:30"
            event = {
                "id": 63, "timestamp": timestamp, "host": "NVR",
                "source": "Windows Security/System", "product": "windows",
                "category": "service", "action": "event", "outcome": "unknown",
                "severity": "high", "message": "Windows System event 7045",
                "source_ip": "", "user": "", "process": "", "event_id": "7045",
                "raw_json": {"Channel": "System", "EventID": "7045", "Computer": "NVR",
                             "Provider": "Service Control Manager", "RecordId": "66100",
                             "TimeCreated": timestamp},
            }
            alert = {
                "id": 2, "host": "NVR", "entity": "NVR", "title": "Service installation observed",
                "status": "new", "rule_id": "WIN-004", "severity": "high",
                "timestamp": timestamp, "description": "Verify the service installation.",
                "notes": "", "fingerprint": "WIN-004|NVR|7045",
                "evidence": {"event_id": "7045", "message": "Windows System event 7045"},
            }
            manifest = {
                "source_device": "NVR", "intended_destination_device": "Sandhya",
                "event_count": 1, "alert_count": 1,
            }
            (source / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            (source / "events.jsonl").write_text(json.dumps(event) + "\n", encoding="utf-8")
            (source / "alerts.json").write_text(json.dumps([alert]), encoding="utf-8")

            store = Store(str(db_path))
            store.close()

            loaded_manifest, events, alerts, meta = migration.load_source(source)
            connection = migration.connect_db(db_path)
            try:
                plan = migration.classify_events(connection, events)
                alert_plan = migration.classify_alerts(connection, alerts)
                self.assertEqual(len(plan["eligible"]), 1)
                self.assertEqual(len(alert_plan["eligible"]), 1)
            finally:
                connection.close()

            report = migration.build_report(
                loaded_manifest, events, alerts, meta, plan, alert_plan, db_path, "test-nvr-batch"
            )
            applied = migration.apply_import(
                db_path, events, alerts, "test-nvr-batch",
                meta["files"]["manifest.json"]["sha256"], report, backup_dir
            )
            self.assertEqual(applied["imported_events"], 1)
            self.assertEqual(applied["imported_alerts"], 1)
            self.assertEqual(applied["sqlite_integrity_after"], "ok")

            connection = migration.connect_db(db_path)
            try:
                event_row = connection.execute(
                    "SELECT host,source_device,source_record_id,record_origin,imported_at FROM events"
                ).fetchone()
                alert_row = connection.execute(
                    "SELECT host,source_device,source_record_id,record_origin,source_event_record_id FROM alerts"
                ).fetchone()
                self.assertEqual(event_row["host"], "NVR")
                self.assertEqual(event_row["source_device"], "NVR")
                self.assertEqual(event_row["source_record_id"], "63")
                self.assertEqual(event_row["record_origin"], "historical_import")
                self.assertTrue(event_row["imported_at"])
                self.assertEqual(alert_row["source_record_id"], "2")
                self.assertEqual(alert_row["source_event_record_id"], "63")
                second_plan = migration.classify_events(connection, events)
                second_alert_plan = migration.classify_alerts(connection, alerts)
                self.assertEqual(len(second_plan["eligible"]), 0)
                self.assertEqual(len(second_plan["duplicates"]), 1)
                self.assertEqual(len(second_alert_plan["eligible"]), 0)
                self.assertEqual(len(second_alert_plan["duplicates"]), 1)
            finally:
                connection.close()


if __name__ == "__main__":
    unittest.main()
