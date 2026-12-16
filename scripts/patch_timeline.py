from pathlib import Path
p=Path(r"C:\Users\guntu\Projects\SentinelOps\web\app.js")
s=p.read_text(encoding="utf-8-sig")
d=chr(36)
start='   <section class="detail-section"><h3>Related event records ('+d+'{events.length})</h3>'
end='   <section class="detail-section"><h3>What should I do next?</h3>'
i=s.index(start); j=s.index(end,i)
replacement=r'''   <section class="detail-section"><h3>Activity timeline · 15 minutes before and after</h3>
   <p class="timeline-help">Events from the same host, ordered from oldest to newest around this alert. The alert itself is marked when an event shares its timestamp.</p>
   <div class="timeline">\${events.length?events.map(e=>{
    const sameTime=String(e.timestamp)===String(a.timestamp);
    const before=new Date(e.timestamp).getTime()<new Date(a.timestamp).getTime();
    const relation=sameTime?"Alert timestamp":before?"Before alert":"After alert";
    return \`<article class="timeline-item \${sameTime?"timeline-alert":""}"><div class="timeline-rail"><i></i></div><div class="timeline-card"><div class="timeline-meta"><b>\${esc(relation)}</b><time>\${esc(niceTime(e.timestamp))}</time></div><h4>\${esc(e.action)} · Event ID \${esc(e.event_id||"—")}</h4><p>\${esc(e.message||"No event message was recorded.")}</p><div class="timeline-facts">\${field("User",e.user)}\${field("Source IP",e.source_ip)}\${field("Process / service",e.process)}\${field("Source",e.source)}</div></div></article>\`;
   }).join(""):'<p class="empty">No other events from this host were stored within 15 minutes before or after this alert. The alert evidence above is still available.</p>'}</div></section>
'''
replacement=replacement.replace("\\"+d+"{",d+"{")
s=s[:i]+replacement+s[j:]
p.write_text(s,encoding="utf-8")
print("Updated alert details to render the activity timeline.")
