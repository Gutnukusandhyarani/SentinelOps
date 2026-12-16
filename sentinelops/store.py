"""SQLite persistence with lightweight schema initialization."""
from __future__ import annotations
import json
import sqlite3
from pathlib import Path
from .models import SecurityEvent, utc_now
from .provenance import ensure_provenance_schema, event_fingerprint

DEFAULT_DB = Path("data/sentinelops.db")

class Store:
    def __init__(self, path: str | Path = DEFAULT_DB):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path, timeout=20)
        self.conn.row_factory = sqlite3.Row
        self.initialize()

    def initialize(self):
        self.conn.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS events (
          id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, host TEXT,
          source TEXT, product TEXT, category TEXT, action TEXT, outcome TEXT,
          severity TEXT, message TEXT, source_ip TEXT, user TEXT, process TEXT,
          event_id TEXT, raw_json TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp);
        CREATE INDEX IF NOT EXISTS idx_events_action ON events(action);
        CREATE TABLE IF NOT EXISTS alerts (
          id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id TEXT NOT NULL, title TEXT NOT NULL,
          severity TEXT NOT NULL, timestamp TEXT NOT NULL, host TEXT, entity TEXT,
          description TEXT, evidence TEXT, status TEXT NOT NULL DEFAULT 'new',
          notes TEXT NOT NULL DEFAULT '', fingerprint TEXT UNIQUE
        );
        CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(timestamp);
        CREATE TABLE IF NOT EXISTS fim_baseline (
          path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, size INTEGER NOT NULL,
          modified_ns INTEGER NOT NULL, captured_at TEXT NOT NULL
        );
        """)
        self.conn.commit()
        ensure_provenance_schema(self.conn)

    def add_event(self, event: SecurityEvent) -> int:
        raw = event.raw or {}
        fingerprint = event_fingerprint({
            "timestamp": event.timestamp, "host": event.host, "source": event.source,
            "product": event.product, "category": event.category, "action": event.action,
            "outcome": event.outcome, "severity": event.severity, "message": event.message,
            "source_ip": event.source_ip, "user": event.user, "process": event.process,
            "event_id": event.event_id, "raw_json": raw,
        })
        self.conn.execute("BEGIN IMMEDIATE")
        existing = self.conn.execute(
            "SELECT id FROM events WHERE event_fingerprint=? AND is_duplicate=0 LIMIT 1",
            (fingerprint,)
        ).fetchone()
        if existing:
            self.conn.rollback()
            return 0
        try:
            cur = self.conn.execute("""
            INSERT INTO events(timestamp,host,source,product,category,action,outcome,severity,
              message,source_ip,user,process,event_id,raw_json,source_device,record_origin,
              event_fingerprint,is_duplicate)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0)
            """, (event.timestamp,event.host,event.source,event.product,event.category,event.action,
                  event.outcome,event.severity,event.message,event.source_ip,event.user,event.process,
                  event.event_id,json.dumps(raw, ensure_ascii=False),event.host,"live",fingerprint))
            self.conn.commit()
            return int(cur.lastrowid)
        except sqlite3.IntegrityError:
            self.conn.rollback()
            return 0

    def add_alert(self, alert: dict) -> bool:
        try:
            self.conn.execute("""
            INSERT INTO alerts(rule_id,title,severity,timestamp,host,entity,description,evidence,
              fingerprint,source_device,record_origin)
            VALUES(?,?,?,?,?,?,?,?,?,?,?)
            """, (alert["rule_id"],alert["title"],alert["severity"],alert["timestamp"],
                  alert.get("host",""),alert.get("entity",""),alert.get("description",""),
                  json.dumps(alert.get("evidence",{}), ensure_ascii=False),alert["fingerprint"],
                  alert.get("host",""),"live"))
            self.conn.commit()
            return True
        except sqlite3.IntegrityError:
            self.conn.rollback()
            return False

    def recent_events(self, limit: int = 100, offset: int = 0, host: str | None = None,
                      start_date: str | None = None, end_date: str | None = None,
                      origin: str | None = None) -> list[dict]:
        where = ["COALESCE(is_duplicate,0)=0"]
        params: list[object] = []
        if host:
            where.append("source_device=?")
            params.append(host)
        if start_date:
            where.append("julianday(timestamp)>=julianday(?)")
            params.append(start_date + "T00:00:00+00:00")
        if end_date:
            from datetime import date, timedelta
            end_exclusive = (date.fromisoformat(end_date) + timedelta(days=1)).isoformat()
            where.append("julianday(timestamp)<julianday(?)")
            params.append(end_exclusive + "T00:00:00+00:00")
        if origin:
            where.append("record_origin=?")
            params.append(origin)
        params.extend([max(1, min(int(limit), 500)), max(0, int(offset))])
        sql = ("SELECT * FROM events WHERE " + " AND ".join(where) +
               " ORDER BY julianday(timestamp) DESC,id DESC LIMIT ? OFFSET ?")
        rows = self.conn.execute(sql, tuple(params)).fetchall()
        result=[]
        for r in rows:
            item=dict(r); item["raw"]=json.loads(item.pop("raw_json") or "{}"); result.append(item)
        return result

    def recent_alerts(self, limit: int = 100, offset: int = 0) -> list[dict]:
        rows=self.conn.execute(
            "SELECT * FROM alerts ORDER BY julianday(timestamp) DESC,id DESC LIMIT ? OFFSET ?",
            (max(1, min(int(limit), 500)), max(0, int(offset)))
        ).fetchall()
        result=[]
        for r in rows:
            item=dict(r); item["evidence"]=json.loads(item["evidence"] or "{}"); result.append(item)
        return result

    def summary(self) -> dict:
        total=self.conn.execute("SELECT COUNT(*) FROM events WHERE COALESCE(is_duplicate,0)=0").fetchone()[0]
        alerts=self.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        new_alerts=self.conn.execute("SELECT COUNT(*) FROM alerts WHERE status='new'").fetchone()[0]
        critical=self.conn.execute("SELECT COUNT(*) FROM alerts WHERE severity='critical' AND status='new'").fetchone()[0]
        by_severity={r["severity"]:r["n"] for r in self.conn.execute("SELECT severity,COUNT(*) n FROM alerts GROUP BY severity")}
        return {"events":total,"alerts":alerts,"new_alerts":new_alerts,"critical_open":critical,"alerts_by_severity":by_severity}

    def public_summary(self) -> dict:
        """Return aggregate counts only; never include raw endpoint identifiers or evidence."""
        summary=self.summary()
        last=self.conn.execute("SELECT MAX(timestamp) FROM events").fetchone()[0]
        return {
            "events": summary["events"],
            "alerts": summary["alerts"],
            "new_alerts": summary["new_alerts"],
            "critical_open": summary["critical_open"],
            "alerts_by_severity": summary["alerts_by_severity"],
            "last_event_at": last,
        }

    def public_activity(self, days: int=14) -> list[dict]:
        """Return daily totals only; no host, user, IP, process or raw message fields."""
        days=max(1,min(int(days),30))
        event_rows=self.conn.execute(
            "SELECT substr(timestamp,1,10) AS day, COUNT(*) AS total FROM events "
            "WHERE COALESCE(is_duplicate,0)=0 AND julianday(timestamp) >= julianday('now', ?) GROUP BY day",
            (f"-{days-1} days",)
        ).fetchall()
        alert_rows=self.conn.execute(
            "SELECT substr(timestamp,1,10) AS day, COUNT(*) AS total FROM alerts "
            "WHERE julianday(timestamp) >= julianday('now', ?) GROUP BY day",
            (f"-{days-1} days",)
        ).fetchall()
        events={str(row["day"]):int(row["total"]) for row in event_rows if row["day"]}
        alerts={str(row["day"]):int(row["total"]) for row in alert_rows if row["day"]}
        from datetime import date, timedelta
        today=date.today()
        return [
            {"day":(today-timedelta(days=offset)).isoformat(),
             "events":events.get((today-timedelta(days=offset)).isoformat(),0),
             "alerts":alerts.get((today-timedelta(days=offset)).isoformat(),0)}
            for offset in range(days-1,-1,-1)
        ]

    def update_alert(self, alert_id: int, status: str, notes: str) -> bool:
        if status not in {"new","investigating","resolved","false_positive"}:
            raise ValueError("invalid triage status")
        cur=self.conn.execute("UPDATE alerts SET status=?,notes=? WHERE id=?",
                              (status,notes[:4000],alert_id))
        self.conn.commit()
        return cur.rowcount > 0

    def fim_rows(self) -> list[dict]:
        return [dict(r) for r in self.conn.execute("SELECT * FROM fim_baseline")]

    def upsert_fim(self, path: str, sha256: str, size: int, modified_ns: int):
        self.conn.execute("""INSERT INTO fim_baseline(path,sha256,size,modified_ns,captured_at)
        VALUES(?,?,?,?,?) ON CONFLICT(path) DO UPDATE SET sha256=excluded.sha256,
        size=excluded.size,modified_ns=excluded.modified_ns,captured_at=excluded.captured_at""",
        (path,sha256,size,modified_ns,utc_now()))
        self.conn.commit()

    def close(self):
        self.conn.close()

    def alert_detail(self, alert_id: int) -> dict | None:
        row = self.conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if row is None:
            return None
        alert = dict(row)
        alert["evidence"] = json.loads(alert.get("evidence") or "{}")
        events = self.conn.execute(
            "SELECT * FROM events WHERE timestamp=? AND host=? ORDER BY id DESC LIMIT 5",
            (alert["timestamp"], alert.get("host") or "")
        ).fetchall()
        related = []
        for event in events:
            item = dict(event)
            item["raw"] = json.loads(item.pop("raw_json") or "{}")
            related.append(item)
        return {"alert": alert, "related_events": related}

    def alert_detail(self, alert_id: int) -> dict | None:
        row = self.conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if row is None:
            return None
        alert = dict(row)
        alert["evidence"] = json.loads(alert.get("evidence") or "{}")
        # Build a 15-minute-before/after timeline on the same host.
        # If the alert has no host, use its exact timestamp to avoid mixing devices.
        if alert.get("host"):
            events = self.conn.execute(
                "SELECT * FROM events WHERE host=? AND COALESCE(is_duplicate,0)=0 AND julianday(timestamp) BETWEEN "
                "julianday(?) - (15.0/1440.0) AND julianday(?) + (15.0/1440.0) "
                "ORDER BY julianday(timestamp) ASC LIMIT 100",
                (alert["host"], alert["timestamp"], alert["timestamp"])
            ).fetchall()
        else:
            events = self.conn.execute(
                "SELECT * FROM events WHERE timestamp=? ORDER BY id ASC LIMIT 20",
                (alert["timestamp"],)
            ).fetchall()
        related = []
        for event in events:
            item = dict(event)
            item["raw"] = json.loads(item.pop("raw_json") or "{}")
            related.append(item)
        return {"alert": alert, "related_events": related, "timeline_window_minutes": 15}

    def event_detail(self, event_id: int) -> dict | None:
        row = self.conn.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
        if row is None:
            return None
        event = dict(row)
        event["raw"] = json.loads(event.pop("raw_json") or "{}")
        alerts = self.conn.execute(
            "SELECT id,rule_id,title,severity,status,timestamp,description FROM alerts "
            "WHERE host=? AND timestamp=? ORDER BY id DESC",
            (event.get("host") or "", event["timestamp"])
        ).fetchall()
        return {"event": event, "related_alerts": [dict(a) for a in alerts]}

    def attack_chains(self, limit: int = 50) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM alerts WHERE rule_id='CORR-001' ORDER BY id DESC LIMIT ?",
            (max(1, min(int(limit), 100)),)
        ).fetchall()
        chains = []
        for row in rows:
            alert = dict(row)
            evidence = json.loads(alert.get("evidence") or "{}")
            created = evidence.get("account_created_event") or {}
            member = evidence.get("group_membership_event") or {}
            created_id = created.get("id")
            member_row = self.conn.execute(
                "SELECT id FROM events WHERE host=? AND timestamp=? AND action='group_member_added' "
                "AND user=? ORDER BY id DESC LIMIT 1",
                (alert.get("host") or "", member.get("timestamp") or alert.get("timestamp"), member.get("user") or alert.get("entity") or "")
            ).fetchone()
            nodes = [
                {"event_id": created_id, "windows_event_id": created.get("event_id"),
                 "timestamp": created.get("timestamp"), "label": "Account created",
                 "user": created.get("user"), "message": created.get("message"),
                 "host": alert.get("host")},
                {"event_id": int(member_row["id"]) if member_row else None,
                 "windows_event_id": member.get("event_id"),
                 "timestamp": member.get("timestamp"), "label": "Added to security group",
                 "user": member.get("user"), "message": member.get("message"),
                 "host": alert.get("host")}
            ]
            chains.append({"alert": alert, "nodes": nodes,
                           "elapsed_seconds": evidence.get("elapsed_seconds"),
                           "window_minutes": evidence.get("correlation_window_minutes", 30)})
        return chains
