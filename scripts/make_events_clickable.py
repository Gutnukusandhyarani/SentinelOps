from pathlib import Path
p=Path(r"C:\Users\guntu\Projects\SentinelOps\web\app.js")
s=p.read_text(encoding="utf-8-sig")
d=chr(36)
old='<td><div class="event-title">'+d+'{esc(e.action)}</div><div class="event-sub">'+d+'{esc(e.category)} Â· ID '+d+'{esc(e.event_id||"â€”")}</div></td>'
new='<td><button class="alert-open" onclick="showEvent('+d+'{Number(e.id)})"><span class="event-title">'+d+'{esc(e.action)}</span><span class="event-sub">'+d+'{esc(e.category)} Â· ID '+d+'{esc(e.event_id||"â€”")} Â· View details</span></button></td>'
if old in s:
 s=s.replace(old,new)
else:
 print("Could not find exact recent-events cell pattern; leaving table unchanged.")
p.write_text(s,encoding="utf-8")
print("Updated recent event rows.")
