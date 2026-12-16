import tempfile
from pathlib import Path
from sentinelops.store import Store
from sentinelops.models import SecurityEvent
from sentinelops.detector import detect_builtin

with tempfile.TemporaryDirectory() as td:
    store=Store(Path(td)/"test.db")
    created=SecurityEvent("2026-12-13T10:00:00Z","TEST-PC","Windows Security","windows","identity","account_created","success","medium","Account created","", "testuser","","4720",{})
    store.add_event(created)
    added=SecurityEvent("2026-12-13T10:12:00Z","TEST-PC","Windows Security","windows","identity","group_member_added","success","high","Account added to group","", "testuser","","4728",{})
    store.add_event(added)
    alerts=detect_builtin(added,store)
    corr=[a for a in alerts if a["rule_id"]=="CORR-001"]
    assert len(corr)==1, alerts
    assert corr[0]["evidence"]["elapsed_seconds"]==720
    print("PASS: matching account creation + group membership change creates CORR-001.")
    print("Evidence:", corr[0]["evidence"]["account_created_event"]["event_id"], "->", corr[0]["evidence"]["group_membership_event"]["event_id"])
    store.close()
