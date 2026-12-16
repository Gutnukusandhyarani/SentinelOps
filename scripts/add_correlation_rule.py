from pathlib import Path
p=Path(r"C:\Users\guntu\Projects\SentinelOps\sentinelops\detector.py")
s=p.read_text(encoding="utf-8-sig")
needle='''    return alerts

def _get_path(record, dotted):'''
insert='''    # Correlate a newly created account with a subsequent security-group
    # membership change on the same host within 30 minutes.
    if event.action == "group_member_added" and event.host and event.user:
        now = _parse_time(event.timestamp)
        since = (now - timedelta(minutes=30)).isoformat()
        prior = store.conn.execute(
            "SELECT id,timestamp,event_id,user,message,source_ip,process,raw_json "
            "FROM events WHERE action='account_created' AND host=? AND user=? "
            "AND julianday(timestamp)>=julianday(?) "
            "AND julianday(timestamp)<=julianday(?) "
            "ORDER BY julianday(timestamp) DESC LIMIT 1",
            (event.host, event.user, since, now.isoformat())
        ).fetchone()
        if prior:
            previous = dict(prior)
            previous["raw"] = json.loads(previous.pop("raw_json") or "{}")
            elapsed = max(0, int((now - _parse_time(previous["timestamp"])).total_seconds()))
            rule = {
                "id":"CORR-001",
                "title":"New account added to a security group shortly after creation",
                "severity":"critical",
                "description":"The same account was created and then added to a security group on the same host within 30 minutes. Verify the account owner, group privilege level, and approval.",
            }
            entity = event.user
            fingerprint = f"CORR-001|{event.host}|{entity}|{previous['id']}"
            alerts.append(_make_alert(rule, event, entity, {
                "correlation_window_minutes":30,
                "account_created_event":previous,
                "group_membership_event":{
                    "timestamp":event.timestamp,
                    "event_id":event.event_id,
                    "user":event.user,
                    "message":event.message,
                    "raw":event.raw or {},
                },
                "elapsed_seconds":elapsed,
                "host":event.host,
                "user":event.user,
            }, fingerprint))
    return alerts

def _get_path(record, dotted):'''
if 'CORR-001' not in s:
    if needle not in s:
        raise SystemExit("Could not locate detect_builtin insertion point; no changes made.")
    s=s.replace(needle,insert,1)
p.write_text(s,encoding="utf-8")
print("Added CORR-001 multi-event correlation rule.")
