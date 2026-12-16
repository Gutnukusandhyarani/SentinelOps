from pathlib import Path
p=Path(r"C:\Users\guntu\Projects\SentinelOps\web\app.js")
s=p.read_text(encoding="utf-8-sig")
d=chr(36); tick=chr(96)
needle='function closeAlertDetails(){$("alert-detail").hidden=true;}'
renderer=r'''
async function showEvent(id){
 const panel=$("alert-detail");panel.hidden=false;$("detail-content").innerHTML='<p class="empty">Loading event details…</p>';
 panel.scrollIntoView({behavior:"smooth",block:"start"});
 try{
  const data=await get("/api/events/"+encodeURIComponent(id)),e=data.event,alerts=data.related_alerts||[],raw=e.raw||{};
  let html='<div class="detail-top"><div><div class="eyebrow">EVENT INVESTIGATION / #'+esc(e.id)+'</div><h2>'+esc(e.action||"Event details")+'</h2><div class="detail-badges">'+severity(e.severity)+' <span class="pill">'+esc(e.category||"event")+'</span></div></div><button class="refresh" onclick="closeAlertDetails()">Close details ✕</button></div>';
  html+='<div class="detail-grid">'+field("Event ID",e.event_id)+field("Host",e.host)+field("Source",e.source)+field("Product",e.product)+field("Category",e.category)+field("Outcome",e.outcome)+field("Timestamp",niceTime(e.timestamp))+field("User",e.user)+field("Source IP",e.source_ip)+field("Process / service",e.process)+'</div>';
  html+='<section class="detail-section"><h3>Event message</h3><p>'+esc(e.message||"No event message was recorded.")+'</p></section>';
  html+='<section class="detail-section"><h3>Related alerts ('+alerts.length+')</h3>';
  html+=alerts.length?alerts.map(a=>'<article class="related-event"><b>'+esc(a.title)+' · '+esc(a.rule_id)+'</b><span>'+esc(a.severity)+' · '+esc(a.status)+' · '+esc(niceTime(a.timestamp))+'</span><p>'+esc(a.description||"")+'</p><button class="triage" onclick="showAlert('+Number(a.id)+')">Open alert investigation</button></article>').join(""):'<p>No alert with the exact same host and timestamp is linked to this event.</p>';
  html+='</section><section class="detail-section"><h3>Raw event data</h3><details class="raw-evidence" open><summary>View complete raw JSON</summary><pre>'+esc(JSON.stringify(raw,null,2))+'</pre></details></section>';
  $("detail-content").innerHTML=html;
 }catch(err){$("detail-content").innerHTML='<p class="empty">Could not load event details: '+esc(err.message)+'</p>';}
}
'''
if "async function showEvent(" not in s:
 s=s.replace(needle,renderer+"\n"+needle)
# Append a view-event button to each timeline card using a stable substring.
old=d+'{field("Source",e.source)}</div></div></article>'+tick+';'
new=d+'{field("Source",e.source)}</div><button class="triage timeline-open" onclick="showEvent('+d+'{Number(e.id)})">View full event details</button></div></article>'+tick+';'
s=s.replace(old,new)
# Make recent event title clickable.
old='<div class="event-title">'+d+'{esc(e.action)}</div><div class="event-sub">'+d+'{esc(e.category)} · ID '+d+'{esc(e.event_id||"—")}</div>'
new='<button class="alert-open" onclick="showEvent('+d+'{Number(e.id)})"><span class="event-title">'+d+'{esc(e.action)}</span><span class="event-sub">'+d+'{esc(e.category)} · ID '+d+'{esc(e.event_id||"—")} · View details</span></button>'
s=s.replace(old,new)
p.write_text(s,encoding="utf-8")
print("Added clickable event detail views.")
