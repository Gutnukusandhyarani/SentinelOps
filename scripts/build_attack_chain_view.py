from pathlib import Path
import json
root=Path(r"C:\Users\guntu\Projects\SentinelOps")
# Add a Store method that expands stored CORR-001 evidence into event-chain nodes.
p=root/"sentinelops"/"store.py"
s=p.read_text(encoding="utf-8-sig")
if "def attack_chains(" not in s:
 s += '''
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
'''
 p.write_text(s,encoding="utf-8")
# Add endpoint.
p=root/"sentinelops"/"server.py"
s=p.read_text(encoding="utf-8-sig")
needle='            if parsed.path.startswith("/api/events/") and parsed.path.count("/") == 3:'
route='''            if parsed.path == "/api/attack-chains":
                return self._json(store.attack_chains(50))
'''
if route.strip() not in s:
 if needle not in s: raise SystemExit("Could not locate API route insertion point")
 s=s.replace(needle,route+needle)
p.write_text(s,encoding="utf-8")
# Insert visual panel into the dashboard.
p=root/"web"/"index.html"
s=p.read_text(encoding="utf-8-sig")
marker='''    <section class="panel" id="alerts">'''
panel='''    <section class="panel" id="attack-chains">
      <div class="panel-head"><div><div class="eyebrow">CORRELATED INVESTIGATIONS</div><h2>Attack chains</h2></div><span class="count" id="chain-count">0 chains</span></div>
      <div id="attack-chains-body" class="chain-list"><p class="empty">No correlated attack chains detected yet. Chains appear when related events match a correlation rule.</p></div>
    </section>
'''
if 'id="attack-chains"' not in s:
 if marker not in s: raise SystemExit("Could not locate alerts panel")
 s=s.replace(marker,panel+marker,1)
p.write_text(s,encoding="utf-8")
# Add styling.
css=root/"web"/"styles.css"
css.write_text("""
/* Correlated event attack-chain view */
.chain-list{padding:0 20px 18px}
.chain-card{border:1px solid #34445f;background:#0d1728;border-radius:10px;padding:15px;margin:0 0 12px}
.chain-head{display:flex;justify-content:space-between;gap:12px;align-items:flex-start;flex-wrap:wrap}
.chain-head h3{font-size:14px;margin:0 0 5px;color:#e8efff}
.chain-head p{font-size:11px;color:var(--muted);margin:0}
.chain-flow{display:grid;grid-template-columns:minmax(0,1fr) 30px minmax(0,1fr);align-items:stretch;gap:8px;margin:14px 0}
.chain-node{border:1px solid #2a3b56;background:#121f33;border-radius:8px;padding:11px;min-width:0}
.chain-node b{display:block;font-size:12px;color:#dce9ff;margin-bottom:6px}
.chain-node small{display:block;font-size:10px;color:var(--muted);margin-top:4px;overflow-wrap:anywhere}
.chain-arrow{display:grid;place-items:center;color:var(--amber);font-size:20px}
.chain-actions{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.chain-duration{font-size:10px;color:var(--amber);margin:0 0 10px}
@media(max-width:650px){.chain-flow{grid-template-columns:1fr}.chain-arrow{transform:rotate(90deg);height:20px}}
""",encoding="utf-8")
# Add loader and include it in refresh.
p=root/"web"/"app.js"
s=p.read_text(encoding="utf-8-sig")
if "async function loadAttackChains()" not in s:
 loader='''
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
'''
 s=s.replace("async function loadAll(){",loader+"\nasync function loadAll(){",1)
 # Load chains alongside dashboard data; keep current data flow.
 s=s.replace('''  const [summary,alerts,events]=await Promise.all([get("/api/summary"),get("/api/alerts?limit=50"),get("/api/events?limit=50")]);''','''  const [summary,alerts,events]=await Promise.all([get("/api/summary"),get("/api/alerts?limit=50"),get("/api/events?limit=50")]);
  await loadAttackChains();''')
p.write_text(s,encoding="utf-8")
print("Added attack-chain API, dashboard panel, and event drill-down buttons.")
