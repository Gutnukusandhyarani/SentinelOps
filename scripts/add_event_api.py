from pathlib import Path
root=Path(r"C:\Users\guntu\Projects\SentinelOps")
p=root/"sentinelops"/"store.py"
s=p.read_text(encoding="utf-8-sig")
if "def event_detail(" not in s:
 s += '''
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
'''
 p.write_text(s,encoding="utf-8")
p=root/"sentinelops"/"server.py"
s=p.read_text(encoding="utf-8-sig")
needle='            if parsed.path.startswith("/api/alerts/") and parsed.path.count("/") == 3:'
route='''            if parsed.path.startswith("/api/events/") and parsed.path.count("/") == 3:
                try:
                    event_id=int(parsed.path.rsplit("/",1)[-1])
                except ValueError:
                    return self._json({"error":"invalid event id"},400)
                detail=store.event_detail(event_id)
                return self._json(detail if detail else {"error":"event not found"},200 if detail else 404)
'''
if route.strip() not in s:
 s=s.replace(needle,route+needle)
p.write_text(s,encoding="utf-8")
print("Added the event detail API and database lookup.")
