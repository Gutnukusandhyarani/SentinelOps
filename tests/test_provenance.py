from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from sentinelops.models import SecurityEvent
from sentinelops.provenance import ensure_provenance_schema
from sentinelops.store import Store


class ProvenanceTests(unittest.TestCase):
    def _event(self) -> SecurityEvent:
        return SecurityEvent(
            timestamp="2026-12-16T11:00:00+05:30",
            host="Sandhya",
            source="Windows Security/System",
            product="windows",
            category="windows",
            action="event",
            outcome="unknown",
            severity="low",
            message="Test event for deduplication",
            source_ip="",
            user="",
            process="",
            event_id="4624",
            raw={"Channel": "Security", "EventID": "4624", "Computer": "Sandhya", "RecordId": "991"},
        )

    def test_live_event_insert_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            db = str(Path(directory) / "sentinelops.db")
            store = Store(db)
            try:
                event = self._event()
                first_id = store.add_event(event)
                second_id = store.add_event(event)
                self.assertGreater(first_id, 0)
                self.assertEqual(second_id, 0)
                self.assertEqual(store.summary()["events"], 1)
                saved = store.conn.execute(
                    "SELECT source_device,record_origin,is_duplicate FROM events WHERE id=?",
                    (first_id,),
                ).fetchone()
                self.assertEqual(saved["source_device"], "Sandhya")
                self.assertEqual(saved["record_origin"], "live")
                self.assertEqual(saved["is_duplicate"], 0)
            finally:
                store.close()

    def test_backfill_marks_null_fingerprint_duplicate_before_unique_index_update(self):
        with tempfile.TemporaryDirectory() as directory:
            db = str(Path(directory) / "sentinelops.db")
            store = Store(db)
            try:
                event = self._event()
                canonical_id = store.add_event(event)
                self.assertGreater(canonical_id, 0)

                # Recreate the legacy state: a later duplicate row was inserted
                # without a fingerprint after provenance schema initialization.
                store.conn.execute("DROP INDEX ux_events_canonical_fingerprint")
                store.conn.execute(
                    """
                    INSERT INTO events(
                        timestamp,host,source,product,category,action,outcome,severity,
                        message,source_ip,user,process,event_id,raw_json,source_device,
                        record_origin,event_fingerprint,is_duplicate
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,0)
                    """,
                    (
                        event.timestamp, event.host, event.source, event.product,
                        event.category, event.action, event.outcome, event.severity,
                        event.message, event.source_ip, event.user, event.process,
                        event.event_id, json.dumps(event.raw, ensure_ascii=False),
                        event.host, "live",
                    ),
                )
                duplicate_id = store.conn.execute("SELECT MAX(id) FROM events").fetchone()[0]
                store.conn.commit()

                result = ensure_provenance_schema(store.conn)
                self.assertEqual(result["backfilled"], 1)
                self.assertEqual(result["duplicates_marked"], 1)

                canonical = store.conn.execute(
                    "SELECT event_fingerprint,is_duplicate,duplicate_of_id FROM events WHERE id=?",
                    (canonical_id,),
                ).fetchone()
                duplicate = store.conn.execute(
                    "SELECT event_fingerprint,is_duplicate,duplicate_of_id FROM events WHERE id=?",
                    (duplicate_id,),
                ).fetchone()
                self.assertEqual(canonical["is_duplicate"], 0)
                self.assertIsNone(canonical["duplicate_of_id"])
                self.assertEqual(duplicate["is_duplicate"], 1)
                self.assertEqual(duplicate["duplicate_of_id"], canonical_id)
                self.assertEqual(duplicate["event_fingerprint"], canonical["event_fingerprint"])
                indexes = {row[1] for row in store.conn.execute("PRAGMA index_list(events)")}
                self.assertIn("ux_events_canonical_fingerprint", indexes)
                self.assertEqual(store.conn.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
