const $ = id => document.getElementById(id);
const esc = value => String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const niceTime = value => { try { return new Date(value).toLocaleString(); } catch { return value || "â€”"; } };
async function get(path){const response=await fetch(path,{cache:"no-store"});if(!response.ok)throw new Error(`HTTP ${response.status}`);return response.json();}
function severity(value){const s=String(value||"low").toLowerCase();return `<span class="pill sev-${esc(s)}">${esc(s)}</span>`;}
function status(value){const s=String(value||"new");return `<span class="pill status status-${esc(s)}">${esc(s.replace("_"," "))}</span>`;}
function originLabel(record){const device=record.source_device||record.host||"Unknown device";const origin=record.record_origin||"pre_migration";const label=origin==="historical_import"?"historical import":origin==="live"?"live":origin==="pre_existing_match"?"matched existing":"existing record";return `${device} · ${label}`;}
function field(label,value){return `<div class="detail-field"><span>${esc(label)}</span><b>${esc(value||"â€”")}</b></div>`;}
function explainReason(a){
 const id=String(a.rule_id||"");
 const descriptions={
 "AUTH-001":"SentinelOps counted at least five failed SSH login events from the same source IP within a rolling 10-minute window. This can indicate password guessing, but a misconfigured client or authorized test can also cause repeated failures.",
 "WIN-001":"A Windows account-creation event (Event ID 4720) matched the account-created detection rule. This may be legitimate administration or an unauthorized account being added.",
 "WIN-002":"A Windows event indicated that an account was added to a security group. Membership changes can grant additional access; confirm the change was approved.",
 "WIN-003":"Windows reported that the Security audit log was cleared (Event ID 1102). This can be legitimate maintenance, but it can also remove audit evidence and needs prompt verification.",
 "WIN-004":"A Windows service-installation event (Event ID 7045 or 4697) matched the service-installed rule. Services can be legitimate software updates or a persistence mechanism; verify the service and installer.",
 "FIM-001":"A watched file no longer matches its saved integrity baseline. Check whether the file was intentionally changed, replaced, added, or removed."
 };
 return descriptions[id] || (a.description || "The event matched a configured SentinelOps detection rule. Review the rule description and evidence below to understand the match.");
}
async function showAlert(id){
 const panel=$("alert-detail"); panel.hidden=false; $("detail-content").innerHTML='<p class="empty">Loading alert detailsâ€¦</p>';
 panel.scrollIntoView({behavior:"smooth",block:"start"});
 try{
  const data=await get(`/api/alerts/${encodeURIComponent(id)}`),a=data.alert,events=data.related_events||[];
  const evidence=a.evidence||{};
  $("detail-content").innerHTML=`
   <div class="detail-top"><div><div class="eyebrow">ALERT INVESTIGATION / #${esc(a.id)}</div><h2>${esc(a.title)}</h2><div class="detail-badges">${severity(a.severity)} ${status(a.status)}</div></div><button class="refresh" onclick="closeAlertDetails()">Close details âœ•</button></div>
   <div class="detail-grid">${field("Detection rule",a.rule_id)}${field("Affected host",a.host)}${field("Entity / account / source",a.entity)}${field("Detected at",niceTime(a.timestamp))}${field("Record origin",originLabel(a))}${field("Imported at",a.imported_at?niceTime(a.imported_at):"Not a historical import")}</div>
   <section class="detail-section"><h3>What happened?</h3><p>${esc(a.description||"A detection rule matched an event.")}</p></section>
   <section class="detail-section"><h3>Why did this alert happen?</h3><p>${esc(explainReason(a))}</p></section>
   <section class="detail-section"><h3>Detection evidence</h3><div class="detail-grid">${field("Event ID",evidence.event_id || (evidence.event&&evidence.event.event_id) || (events[0]&&events[0].event_id))}${field("Event message",evidence.message || (evidence.event&&evidence.event.message) || (events[0]&&events[0].message))}${field("Failed attempts in 10 minutes",evidence.failed_attempts_10m)}${field("Source IP",evidence.source_ip || (events[0]&&events[0].source_ip))}</div>
   <details class="raw-evidence"><summary>View complete evidence (JSON)</summary><pre>${esc(JSON.stringify(evidence,null,2))}</pre></details></section>
   <section class="detail-section"><h3>Activity timeline · 15 minutes before and after</h3>
   <p class="timeline-help">Events from the same host, ordered from oldest to newest around this alert. The alert itself is marked when an event shares its timestamp.</p>
   <div class="timeline">${events.length?events.map(e=>{
    const sameTime=String(e.timestamp)===String(a.timestamp);
    const before=new Date(e.timestamp).getTime()<new Date(a.timestamp).getTime();
    const relation=sameTime?"Alert timestamp":before?"Before alert":"After alert";
    return `<article class="timeline-item ${sameTime?"timeline-alert":""}"><div class="timeline-rail"><i></i></div><div class="timeline-card"><div class="timeline-meta"><b>${esc(relation)}</b><time>${esc(niceTime(e.timestamp))}</time></div><h4>${esc(e.action)} · Event ID ${esc(e.event_id||"—")}</h4><p>${esc(e.message||"No event message was recorded.")}</p><div class="timeline-facts">${field("User",e.user)}${field("Source IP",e.source_ip)}${field("Process / service",e.process)}${field("Source",e.source)}</div><button class="triage timeline-open" onclick="showEvent(${Number(e.id)})">View full event details</button></div></article>`;
   }).join(""):'<p class="empty">No other events from this host were stored within 15 minutes before or after this alert. The alert evidence above is still available.</p>'}</div></section>
   <section class="detail-section"><h3>What should I do next?</h3><ol><li>Confirm whether the activity was expected and approved.</li><li>Check the affected account, source, process, or service with the device owner.</li><li>Review nearby events around the alert timestamp for related activity.</li><li>Record your findings using the Review button and update the alert status.</li></ol><p class="caution">An alert is an indicator for investigation, not proof of an attack.</p></section>`;
 }catch(e){$("detail-content").innerHTML=`<p class="empty">Could not load alert details: ${esc(e.message)}</p>`;}
}

async function showEvent(id){
 const panel=$("alert-detail");panel.hidden=false;$("detail-content").innerHTML='<p class="empty">Loading event details…</p>';
 panel.scrollIntoView({behavior:"smooth",block:"start"});
 try{
  const data=await get("/api/events/"+encodeURIComponent(id)),e=data.event,alerts=data.related_alerts||[],raw=e.raw||{};
  let html='<div class="detail-top"><div><div class="eyebrow">EVENT INVESTIGATION / #'+esc(e.id)+'</div><h2>'+esc(e.action||"Event details")+'</h2><div class="detail-badges">'+severity(e.severity)+' <span class="pill">'+esc(e.category||"event")+'</span></div></div><button class="refresh" onclick="closeAlertDetails()">Close details ✕</button></div>';
  html+='<div class="detail-grid">'+field("Event ID",e.event_id)+field("Host",e.host)+field("Source",e.source)+field("Product",e.product)+field("Category",e.category)+field("Outcome",e.outcome)+field("Timestamp",niceTime(e.timestamp))+field("User",e.user)+field("Source IP",e.source_ip)+field("Process / service",e.process)+field("Record origin",originLabel(e))+field("Original source record ID",e.source_record_id)+field("Imported at",e.imported_at?niceTime(e.imported_at):"Not a historical import")+'</div>';
  html+='<section class="detail-section"><h3>Event message</h3><p>'+esc(e.message||"No event message was recorded.")+'</p></section>';
  html+='<section class="detail-section"><h3>Related alerts ('+alerts.length+')</h3>';
  html+=alerts.length?alerts.map(a=>'<article class="related-event"><b>'+esc(a.title)+' · '+esc(a.rule_id)+'</b><span>'+esc(a.severity)+' · '+esc(a.status)+' · '+esc(niceTime(a.timestamp))+'</span><p>'+esc(a.description||"")+'</p><button class="triage" onclick="showAlert('+Number(a.id)+')">Open alert investigation</button></article>').join(""):'<p>No alert with the exact same host and timestamp is linked to this event.</p>';
  html+='</section><section class="detail-section"><h3>Raw event data</h3><details class="raw-evidence" open><summary>View complete raw JSON</summary><pre>'+esc(JSON.stringify(raw,null,2))+'</pre></details></section>';
  $("detail-content").innerHTML=html;
 }catch(err){$("detail-content").innerHTML='<p class="empty">Could not load event details: '+esc(err.message)+'</p>';}
}

function closeAlertDetails(){$("alert-detail").hidden=true;}
async function triage(id){
 const alerts=await get("/api/alerts?limit=500");const current=alerts.find(item=>Number(item.id)===Number(id));
 if(!current){alert("Alert no longer exists.");return;}
 const next=prompt("Set status: new, investigating, resolved, false_positive",current.status||"investigating");if(next===null)return;
 const clean=next.trim().toLowerCase();if(!["new","investigating","resolved","false_positive"].includes(clean)){alert("Invalid status.");return;}
 const analystNotes=prompt("Analyst notes (optional):",current.notes||"");if(analystNotes===null)return;
 const result=await fetch(`/api/alerts/${id}/triage`,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({status:clean,notes:analystNotes})});
 if(!result.ok){alert("Unable to update alert.");return;}await loadAll();
}

async function loadAttackChains(){
 try{
  const chains=await get("/api/attack-chains");
  $("chain-count").textContent=chains.length+" chains";
  $("attack-chains-body").innerHTML=chains.length?chains.map(c=>{
   const a=c.alert,n=c.nodes||[],first=n[0]||{},second=n[1]||{};
   const elapsed=Number(c.elapsed_seconds||0),duration=elapsed<60?elapsed+" seconds":Math.floor(elapsed/60)+" minutes";
   const node=(x)=>'<div class="chain-node"><b>'+esc(x.label||"Event")+'</b><small>Windows Event ID: '+esc(x.windows_event_id||"—")+'</small><small>'+esc(niceTime(x.timestamp))+'</small><small>User: '+esc(x.user||"—")+'</small><small>'+esc(x.message||"No message recorded")+'</small></div>';
   return '<article class="chain-card"><div class="chain-head"><div><h3>'+esc(a.title)+'</h3><p>'+esc(a.rule_id)+' · '+esc(a.host||"Unknown host")+' · '+esc(a.entity||"Unknown account")+'</p></div>'+severity(a.severity)+'</div><p class="chain-duration">Sequence completed in '+esc(duration)+' · correlation window '+esc(c.window_minutes)+' minutes</p><div class="chain-flow">'+node(first)+'<div class="chain-arrow">→</div>'+node(second)+'</div><div class="chain-actions">'+(first.event_id?'<button class="triage" onclick="showEvent('+Number(first.event_id)+')">Open account-created event</button>':"")+(second.event_id?'<button class="triage" onclick="showEvent('+Number(second.event_id)+')">Open group-change event</button>':'<span class="event-sub">Group-change event record could not be linked.</span>')+'<button class="triage" onclick="showAlert('+Number(a.id)+')">Open correlation alert</button></div></article>';
  }).join(""):'<p class="empty">No correlated attack chains detected yet. Chains appear when related events match a correlation rule.</p>';
 }catch(e){console.error(e);$("attack-chains-body").innerHTML='<p class="empty">Attack-chain data unavailable: '+esc(e.message)+'</p>';}
}

let eventOffset=0;
const eventPageSize=50;
function eventFilterQuery(offset){const q=new URLSearchParams({limit:String(eventPageSize),offset:String(offset)});const host=$("device-filter").value;const from=$("date-from").value;const to=$("date-to").value;const origin=$("origin-filter").value;if(host)q.set("host",host);if(from)q.set("from",from);if(to)q.set("to",to);if(origin)q.set("origin",origin);return q.toString();}
function renderEventRows(events){return events.map(e=>`<tr><td><button class="alert-open" onclick="showEvent(${Number(e.id)})"><span class="event-title">${esc(e.action)}</span><span class="event-sub">${esc(e.category)} Â· ID ${esc(e.event_id||"â€”")} Â· ${esc(originLabel(e))} · View details</span></button></td><td>${esc(e.host)}</td><td>${esc(e.source)}${e.source_ip?`<div class="event-sub">${esc(e.source_ip)}</div>`:""}</td><td>${esc(e.user||"â€”")}</td><td>${esc(e.outcome)}</td><td>${esc(niceTime(e.timestamp))}</td></tr>`).join("");}
async function loadOlderEvents(){try{const events=await get("/api/events?"+eventFilterQuery(eventOffset));if(events.length){$("events-body").insertAdjacentHTML("beforeend",renderEventRows(events));eventOffset+=events.length;}$("event-count").textContent=`Showing ${eventOffset} events`;$("event-page-count").textContent=`Page ${Math.ceil(eventOffset/eventPageSize)||1}`;$("load-older-events").hidden=events.length<eventPageSize;}catch(e){console.error(e);}}
async function resetEventFilters(){ $("device-filter").value="";$("date-from").value="";$("date-to").value="";$("origin-filter").value="";await loadAll();}
async function loadAll(){
 try{
  const [summary,alerts,events]=await Promise.all([get("/api/summary"),get("/api/alerts?limit=50"),get("/api/events?"+eventFilterQuery(0))]);
  await loadAttackChains();
  $("m-events").textContent=summary.events.toLocaleString();$("m-alerts").textContent=summary.alerts.toLocaleString();$("m-new").textContent=summary.new_alerts.toLocaleString();$("m-critical").textContent=summary.critical_open.toLocaleString();$("nav-alerts").textContent=summary.new_alerts;
  $("alert-count").textContent=`${alerts.length} records`;$("event-count").textContent=`${events.length} records`;
  $("alerts-body").innerHTML=alerts.length?alerts.map(a=>`<tr>
   <td><button class="alert-open" onclick="showAlert(${Number(a.id)})"><span class="event-title">${esc(a.title)}</span><span class="event-sub">${esc(a.rule_id)} Â· ${esc(originLabel(a))} Â· View details â†—</span></button></td>
   <td>${severity(a.severity)}</td><td>${esc(a.entity||"â€”")}</td><td>${esc(niceTime(a.timestamp))}</td><td>${status(a.status)}</td><td><button class="triage" onclick="triage(${Number(a.id)})">Review</button></td></tr>`).join(""):`<tr><td colspan="6" class="empty">No alerts yet. Ingest endpoint logs to begin.</td></tr>`;
  $("events-body").innerHTML=events.length?renderEventRows(events):`<tr><td colspan="6" class="empty">No events ingested yet.</td></tr>`;
  eventOffset=events.length;$("load-older-events").hidden=events.length<eventPageSize;$("event-count").textContent=`Showing ${eventOffset} events`;$("event-page-count").textContent="Page 1";
 }catch(e){console.error(e);$("alerts-body").innerHTML=`<tr><td colspan="6" class="empty">Dashboard API unavailable: ${esc(e.message)}</td></tr>`;}
}
async function loadPublicDashboard(){
 try{
  const [summary,activity]=await Promise.all([get("/api/public/summary"),get("/api/public/activity")]);
  $("pub-events").textContent=Number(summary.events||0).toLocaleString();$("pub-alerts").textContent=Number(summary.alerts||0).toLocaleString();$("pub-new").textContent=Number(summary.new_alerts||0).toLocaleString();$("pub-critical").textContent=Number(summary.critical_open||0).toLocaleString();
  const last=summary.last_event_at?new Date(summary.last_event_at):null;$("public-status").textContent=Number(summary.events||0)>0?"Event records available":"Waiting for endpoint data";
  $("public-last-event").textContent=last&&!Number.isNaN(last.getTime())?`Most recent event timestamp: ${last.toLocaleString()} (no identifying fields are displayed).`:"No endpoint event has been received yet. Connect an authorized collector to begin.";
  const max=Math.max(1,...activity.map(d=>Number(d.events||0)));
  $("public-activity").innerHTML=activity.map(d=>{const count=Number(d.events||0),alerts=Number(d.alerts||0),height=Math.max(3,Math.round(count/max*100));return `<div class="activity-day" title="${esc(d.day)}: ${count} events, ${alerts} alerts"><div class="activity-bar-wrap"><div class="activity-bar" style="height:${height}%"></div></div><b>${count}</b><small>${esc(String(d.day).slice(5))}</small></div>`;}).join("")||'<p class="empty">No activity to display.</p>';
  const sev=summary.alerts_by_severity||{},order=["critical","high","medium","low","info"],total=order.reduce((n,k)=>n+Number(sev[k]||0),0);
  $("public-severity").innerHTML=order.map(k=>`<div class="severity-row"><span class="severity-dot sev-${k}"></span><span>${k}</span><b>${Number(sev[k]||0).toLocaleString()}</b><span class="severity-track"><i style="width:${total?Math.round(Number(sev[k]||0)/total*100):0}%"></i></span></div>`).join("");
 }catch(e){console.error(e);$("public-status").textContent=`Dashboard unavailable: ${esc(e.message)}`;}
}
async function startDashboard(){
 try{const config=await get("/api/config");if(config.public_mode){document.body.classList.add("public-mode");$("public-dashboard").hidden=false;await loadPublicDashboard();setInterval(loadPublicDashboard,15000);return;}}
 catch(e){console.error("Dashboard configuration unavailable",e);}
 loadAll();setInterval(loadAll,15000);
}
for(const id of ["device-filter","date-from","date-to","origin-filter"]){const control=$(id);if(control)control.addEventListener("change",()=>loadAll());}
startDashboard();