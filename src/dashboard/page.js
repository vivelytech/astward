// src/dashboard/page.js
// Premium Astward dashboard. Self-contained single page — all CSS + JS inline,
// charts drawn with pure SVG (no external libraries, works fully offline).
// Light, modern, colorful: stat cards, trend chart, severity donut, top rules,
// top files, time filters (today / week / month / all), plus live/scan/proxy tables.

export const PAGE = String.raw`<!doctype html><html lang="en"><head><meta charset="utf8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Astward — Security Dashboard</title>
<style>
  :root{
    --bg1:#f3f8ff;--bg2:#eef2ff;--card:#ffffff;--ink:#1e293b;--mut:#64748b;
    --block:#ef4444;--warn:#f59e0b;--ok:#10b981;--info:#3b82f6;--violet:#6366f1;--cyan:#06b6d4;
    --line:#eef2f7;--soft:#f8fafc;
  }
  *{box-sizing:border-box}
  body{margin:0;font:14px/1.55 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
    color:var(--ink);min-height:100vh;
    background:
      radial-gradient(1000px 500px at 12% -8%, #e0e7ff 0%, transparent 55%),
      radial-gradient(900px 500px at 95% 0%, #cffafe 0%, transparent 50%),
      linear-gradient(135deg,var(--bg1),var(--bg2))}
  header{padding:18px 28px;display:flex;align-items:center;gap:14px;
    background:linear-gradient(90deg,#6366f1,#3b82f6 55%,#06b6d4);color:#fff;
    box-shadow:0 8px 30px rgba(59,130,246,.28)}
  header .logo{width:34px;height:34px;border-radius:10px;background:rgba(255,255,255,.20);display:grid;place-items:center;font-size:18px}
  header h1{margin:0;font-size:19px;font-weight:800;letter-spacing:-.02em}
  header .sub{opacity:.92;font-size:12.5px;font-weight:500}
  header .right{margin-left:auto;display:flex;align-items:center;gap:14px}
  .pulse{display:flex;align-items:center;gap:8px;font-size:12px;font-weight:700}
  .pulse .dot{width:9px;height:9px;border-radius:50%;background:#bbf7d0;animation:p 1.6s infinite}
  @keyframes p{0%{box-shadow:0 0 0 0 rgba(255,255,255,.6)}70%{box-shadow:0 0 0 9px rgba(255,255,255,0)}100%{box-shadow:0 0 0 0 rgba(255,255,255,0)}}
  .wrap{padding:24px 28px;max-width:1240px;margin:0 auto}
  .toolbar{display:flex;align-items:center;gap:12px;margin-bottom:20px;flex-wrap:wrap}
  .seg{display:inline-flex;background:#fff;border:1px solid var(--line);border-radius:11px;padding:3px;box-shadow:0 2px 8px rgba(30,41,59,.05)}
  .seg button{border:none;background:transparent;padding:7px 15px;border-radius:8px;font-weight:700;font-size:12.5px;color:var(--mut);cursor:pointer}
  .seg button.on{background:linear-gradient(90deg,#6366f1,#3b82f6);color:#fff}
  .spacer{flex:1}
  .stats{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:20px}
  @media(max-width:880px){.stats{grid-template-columns:1fr 1fr}}
  .stat{background:var(--card);border-radius:16px;padding:18px 20px;border:1px solid var(--line);box-shadow:0 6px 20px rgba(30,41,59,.06);position:relative;overflow:hidden}
  .stat::after{content:"";position:absolute;right:-10px;top:-10px;width:56px;height:56px;border-radius:50%;opacity:.10}
  .stat.s1::after{background:var(--violet)}.stat.s2::after{background:var(--block)}.stat.s3::after{background:var(--warn)}.stat.s4::after{background:var(--ok)}
  .stat .n{font-size:30px;font-weight:800;line-height:1}
  .stat .l{color:var(--mut);font-size:11px;text-transform:uppercase;letter-spacing:.5px;margin-top:6px;font-weight:700}
  .stat .d{font-size:11px;margin-top:7px;font-weight:600}
  .up{color:var(--block)}.down{color:var(--ok)}
  .grid2{display:grid;grid-template-columns:1.5fr 1fr;gap:16px;margin-bottom:20px}
  @media(max-width:880px){.grid2{grid-template-columns:1fr}}
  .panel{background:var(--card);border-radius:16px;border:1px solid var(--line);box-shadow:0 6px 20px rgba(30,41,59,.05);overflow:hidden}
  .panel h3{margin:0;padding:15px 20px 0;font-size:13px;font-weight:800;color:var(--ink);display:flex;justify-content:space-between;align-items:center}
  .panel h3 .hint{font-size:11px;color:var(--mut);font-weight:600}
  .panel .body{padding:16px 20px 20px}
  .tabs{display:flex;gap:8px;margin-bottom:16px;flex-wrap:wrap}
  .tab{padding:9px 17px;border-radius:999px;border:1px solid var(--line);background:#fff;cursor:pointer;font-weight:700;font-size:12.5px;color:var(--mut)}
  .tab.active{color:#fff;background:linear-gradient(90deg,#6366f1,#3b82f6);border-color:transparent;box-shadow:0 4px 12px rgba(59,130,246,.3)}
  table{width:100%;border-collapse:collapse}
  td,th{text-align:left;padding:10px 20px;border-bottom:1px solid var(--line);font-size:13px}
  tr:last-child td{border-bottom:none}
  th{color:var(--mut);font-weight:700;font-size:10.5px;text-transform:uppercase;letter-spacing:.5px;background:var(--soft)}
  .tag{padding:3px 10px;border-radius:999px;font-size:10.5px;font-weight:800;text-transform:uppercase}
  .t-block,.t-blocked{background:#fee2e2;color:var(--block)}
  .t-warn,.t-warned{background:#fef3c7;color:#b45309}
  .t-clean{background:#d1fae5;color:#047857}
  .t-flagged{background:#ffedd5;color:#c2410c}
  .t-inbound{background:#dbeafe;color:#1d4ed8}.t-outbound{background:#ede9fe;color:#6d28d9}
  code{color:var(--violet);background:#f5f3ff;padding:1px 6px;border-radius:5px;font-size:12px}
  .file{font-weight:600}
  .time{color:var(--mut);font-variant-numeric:tabular-nums;font-size:12px;white-space:nowrap}
  .empty{padding:46px;text-align:center;color:var(--mut)}
  .empty .big{font-size:32px;margin-bottom:8px}
  .hide{display:none}
  .bar-row{display:flex;align-items:center;gap:10px;margin:9px 0}
  .bar-row .lbl{width:130px;font-size:12px;color:var(--ink);font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .bar-track{flex:1;height:9px;background:var(--soft);border-radius:6px;overflow:hidden}
  .bar-fill{height:100%;border-radius:6px;background:linear-gradient(90deg,#6366f1,#06b6d4)}
  .bar-row .val{width:34px;text-align:right;font-size:12px;font-weight:700;color:var(--mut)}
  .legend{display:flex;gap:16px;flex-wrap:wrap;margin-top:10px;font-size:12px;color:var(--mut)}
  .legend span{display:flex;align-items:center;gap:6px}
  .dotc{width:10px;height:10px;border-radius:3px;display:inline-block}
</style></head><body>
<header>
  <div class="logo">🛡️</div>
  <div><h1>Astward</h1><div class="sub">security dashboard · live</div></div>
  <div class="right"><div class="pulse"><span class="dot"></span> LIVE</div>
  <a href="/api/report" id="reportLink" style="background:rgba(255,255,255,.2);color:#fff;text-decoration:none;padding:8px 15px;border-radius:9px;font-weight:700;font-size:12px">⬇ Report</a></div>
</header>
<div class="wrap">
  <div class="toolbar">
    <div class="seg" id="rangeSeg">
      <button data-r="today">Today</button>
      <button data-r="week" class="on">Week</button>
      <button data-r="month">Month</button>
      <button data-r="all">All</button>
    </div>
    <div class="spacer"></div>
    <div style="font-size:12px;color:var(--mut)" id="lastUpdated"></div>
  </div>
  <div class="stats" id="stats"></div>
  <div class="grid2">
    <div class="panel"><h3>Findings over time <span class="hint" id="trendHint"></span></h3>
      <div class="body"><div id="trend"></div>
        <div class="legend"><span><i class="dotc" style="background:var(--block)"></i> Blocked</span><span><i class="dotc" style="background:var(--warn)"></i> Warnings</span></div>
      </div></div>
    <div class="panel"><h3>Severity breakdown</h3>
      <div class="body" id="severity" style="display:flex;align-items:center;gap:18px;justify-content:center;min-height:180px"></div></div>
  </div>
  <div class="grid2">
    <div class="panel"><h3>Top rules triggered</h3><div class="body" id="topRules"></div></div>
    <div class="panel"><h3>Files with most findings</h3><div class="body" id="topFiles"></div></div>
  </div>
  <div class="tabs">
    <div class="tab active" data-t="live">⚡ Live Watcher</div>
    <div class="tab" data-t="scans">🔍 Full Scans</div>
    <div class="tab" data-t="proxy">🛡 LLM Proxy</div>
    <div class="tab" data-t="mcp">🔌 MCP Activity</div>
    <div class="tab" data-t="settings">⚙️ Settings</div>
  </div>
  <div id="panel-live"></div>
  <div id="panel-scans" class="hide"></div>
  <div id="panel-proxy" class="hide"></div>
  <div id="panel-mcp" class="hide"></div>
  <div id="panel-settings" class="hide"></div>
  <div style="text-align:center;font-size:12px;color:var(--mut);padding:18px 0 6px">Astward is built by <a href="https://vivelytech.com" style="color:inherit">Vively Technology Solutions — https://vivelytech.com</a></div>
</div>
<script>
let DATA={scans:[],live:[],proxy:[]};
let RANGE="week";
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function fmtTime(ts){try{return new Date(ts).toLocaleTimeString();}catch(e){return ts;}}
function rangeStart(){const now=Date.now();if(RANGE==="today")return now-864e5;if(RANGE==="week")return now-7*864e5;if(RANGE==="month")return now-30*864e5;return 0;}
function inRange(ts){return new Date(ts).getTime()>=rangeStart();}
function allFindings(){const out=[];
  for(const run of DATA.scans){if(!inRange(run.startedAt))continue;for(const f of (run.findings||[]))out.push({...f,ts:run.startedAt});}
  for(const e of DATA.live){if(!inRange(e.ts))continue;for(const f of (e.findings||[]))out.push({...f,ts:e.ts});}
  return out;}
function renderStats(){
  const fs=allFindings();
  const blocked=fs.filter(f=>f.action==="block").length;
  const warns=fs.filter(f=>f.action==="warn").length;
  const files=new Set(fs.map(f=>f.file)).size;
  document.getElementById('stats').innerHTML=
    card('s1',fs.length,'Total findings','')+card('s2',blocked,'Blocked',blocked>0?'up':'b0')+
    card('s3',warns,'Warnings','')+card('s4',files,'Files affected','');
  document.getElementById('lastUpdated').textContent='Updated '+new Date().toLocaleTimeString();
}
function card(cls,n,l,trend){const d=trend==='up'?'<div class="d up">▲ needs attention</div>':(trend==='b0'?'<div class="d down">✓ none</div>':'');
  return '<div class="stat '+cls+'"><div class="n">'+n+'</div><div class="l">'+l+'</div>'+d+'</div>';}
function renderTrend(){
  const el=document.getElementById('trend');
  const days=RANGE==="today"?1:RANGE==="week"?7:30;
  const buckets=[];const now=new Date();now.setHours(0,0,0,0);
  for(let i=days-1;i>=0;i--){const d=new Date(now);d.setDate(d.getDate()-i);buckets.push({d,block:0,warn:0});}
  for(const f of allFindings()){const t=new Date(f.ts);t.setHours(0,0,0,0);const b=buckets.find(x=>x.d.getTime()===t.getTime());if(b){if(f.action==="block")b.block++;else if(f.action==="warn")b.warn++;}}
  const W=620,H=170,P=26;const max=Math.max(1,...buckets.map(b=>Math.max(b.block,b.warn)));
  const x=i=>P+(i*(W-2*P)/Math.max(1,buckets.length-1));const y=v=>H-P-(v*(H-2*P)/max);
  const line=(key,col)=>{if(buckets.length===1){const b=buckets[0];return '<circle cx="'+x(0)+'" cy="'+y(b[key])+'" r="4" fill="'+col+'"/>';}
    let p=buckets.map((b,i)=>(i===0?'M':'L')+x(i)+' '+y(b[key])).join(' ');
    let dots=buckets.map((b,i)=>'<circle cx="'+x(i)+'" cy="'+y(b[key])+'" r="3" fill="'+col+'"/>').join('');
    return '<path d="'+p+'" fill="none" stroke="'+col+'" stroke-width="2.5"/>'+dots;};
  let grid='';for(let g=0;g<=3;g++){const yy=P+g*(H-2*P)/3;grid+='<line x1="'+P+'" y1="'+yy+'" x2="'+(W-P)+'" y2="'+yy+'" stroke="#eef2f7"/>';}
  el.innerHTML='<svg viewBox="0 0 '+W+' '+H+'" width="100%" height="180">'+grid+line('warn','#f59e0b')+line('block','#ef4444')+'</svg>';
  document.getElementById('trendHint').textContent=allFindings().length+' in range';
}
function renderSeverity(){
  const fs=allFindings();const sev={critical:0,high:0,medium:0,low:0};
  for(const f of fs){let s=(f.severity||(f.action==="block"?"high":"low")).toLowerCase();if(!(s in sev))s="medium";sev[s]++;}
  const total=Object.values(sev).reduce((a,b)=>a+b,0)||1;
  const cols={critical:"#dc2626",high:"#ef4444",medium:"#f59e0b",low:"#10b981"};
  let off=0,segs="";const R=54,C=2*Math.PI*R;
  for(const k of ["critical","high","medium","low"]){const len=sev[k]/total*C;
    if(len>0)segs+='<circle cx="70" cy="70" r="'+R+'" fill="none" stroke="'+cols[k]+'" stroke-width="20" stroke-dasharray="'+len+' '+(C-len)+'" stroke-dashoffset="'+(-off)+'" transform="rotate(-90 70 70)"/>';off+=len;}
  const legend=Object.entries(sev).map(([k,v])=>'<div style="display:flex;align-items:center;gap:7px;margin:5px 0;font-size:12.5px"><i class="dotc" style="background:'+cols[k]+'"></i><b style="text-transform:capitalize">'+k+'</b><span style="color:var(--mut);margin-left:auto">'+v+'</span></div>').join('');
  document.getElementById('severity').innerHTML='<svg width="140" height="140">'+segs+'<text x="70" y="66" text-anchor="middle" font-size="26" font-weight="800" fill="#1e293b">'+fs.length+'</text><text x="70" y="86" text-anchor="middle" font-size="11" fill="#64748b">findings</text></svg><div style="min-width:140px">'+legend+'</div>';
}
function renderTopRules(){
  const m={};for(const f of allFindings()){if(!f.rule)continue;m[f.rule]=(m[f.rule]||0)+1;}
  const top=Object.entries(m).sort((a,b)=>b[1]-a[1]).slice(0,6);const max=Math.max(1,...top.map(t=>t[1]));
  const el=document.getElementById('topRules');
  if(!top.length){el.innerHTML='<div class="empty" style="padding:24px">No findings in range</div>';return;}
  el.innerHTML=top.map(([r,n])=>'<div class="bar-row"><span class="lbl" title="'+esc(r)+'">'+esc(r)+'</span><span class="bar-track"><span class="bar-fill" style="width:'+(n/max*100)+'%"></span></span><span class="val">'+n+'</span></div>').join('');
}
function renderTopFiles(){
  const m={};for(const f of allFindings()){if(!f.file)continue;m[f.file]=(m[f.file]||0)+1;}
  const top=Object.entries(m).sort((a,b)=>b[1]-a[1]).slice(0,6);const max=Math.max(1,...top.map(t=>t[1]));
  const el=document.getElementById('topFiles');
  if(!top.length){el.innerHTML='<div class="empty" style="padding:24px">No findings in range</div>';return;}
  el.innerHTML=top.map(([f,n])=>{const short=f.length>26?'…'+f.slice(-25):f;return '<div class="bar-row"><span class="lbl" title="'+esc(f)+'">'+esc(short)+'</span><span class="bar-track"><span class="bar-fill" style="width:'+(n/max*100)+'%"></span></span><span class="val">'+n+'</span></div>';}).join('');
}
function renderLive(){
  const el=document.getElementById('panel-live');const evs=DATA.live.filter(e=>inRange(e.ts));
  if(!evs.length){el.innerHTML=emptyBox('⚡','No file activity in range','Save a file while Astward is watching.');return;}
  let rows='';for(const e of evs){const tag='<span class="tag t-'+e.status+'">'+esc(e.status)+'</span>';
    if(e.findings&&e.findings.length){for(const f of e.findings)rows+=row(fmtTime(e.ts),tag,'<span class="file">'+esc(e.file)+'</span>:'+f.line,'<code>'+esc(f.rule)+'</code>',esc(f.description));}
    else rows+=row(fmtTime(e.ts),tag,'<span class="file">'+esc(e.file)+'</span>','—','No issues');}
  el.innerHTML=tableCard('File saves (newest first)',['Time','Status','File','Rule','Detail'],rows);
}
function renderScans(){
  const el=document.getElementById('panel-scans');const runs=DATA.scans.filter(r=>inRange(r.startedAt));
  if(!runs.length){el.innerHTML=emptyBox('🔍','No scans in range','Run <code>astward scan</code>.');return;}
  let html='';for(const run of runs){let rows='';
    if(!run.findings.length)rows='<tr><td colspan=5 class="empty" style="padding:22px">Clean ✓</td></tr>';
    for(const f of run.findings)rows+=row('','<span class="tag t-'+f.action+'">'+esc(f.action)+'</span>','<span class="file">'+esc(f.file)+'</span>:'+(f.line||'-'),'<code>'+esc(f.rule)+'</code>',esc(f.description));
    html+=tableCard(new Date(run.startedAt).toLocaleString()+' — '+run.counts.total+' findings · '+run.counts.blocked+' blocked',['','Action','File','Rule','Detail'],rows);}
  el.innerHTML=html;
}
function renderProxy(){
  const el=document.getElementById('panel-proxy');const evs=DATA.proxy.filter(e=>inRange(e.ts));
  if(!evs.length){el.innerHTML=emptyBox('🛡','No LLM traffic in range','Run <code>astward proxy</code> and point your agent at it.');return;}
  let rows='';for(const e of evs){const dir='<span class="tag t-'+e.direction+'">'+esc(e.direction)+'</span>';const act='<span class="tag t-'+(e.action==='blocked'?'blocked':e.action==='flagged'?'flagged':'warn')+'">'+esc(e.action)+'</span>';
    for(const f of (e.findings||[]))rows+=row(fmtTime(e.ts),dir+' '+act,'<code>'+esc(f.rule)+'</code>','',esc(f.description));}
  el.innerHTML=tableCard('LLM prompts & responses',['Time','Direction / Action','Rule','','Detail'],rows);
}
async function renderSettings(){
  const el=document.getElementById('panel-settings');let s={alerts:{webhook:''}};
  try{const r=await fetch('/api/settings'+location.search);s=await r.json();}catch(e){}
  el.innerHTML='<div class="panel"><h3>🔔 Slack / Discord Alerts</h3><div class="body"><div style="color:var(--mut);margin-bottom:10px;font-size:13px">Paste an incoming webhook URL. Astward pings it whenever something is blocked.</div><input id="wh" placeholder="https://hooks.slack.com/services/..." style="width:100%;padding:10px 12px;border:1px solid var(--line);border-radius:9px;font-size:13px" value="'+esc(s.alerts&&s.alerts.webhook||'')+'"/><div style="margin-top:14px"><button id="save" style="background:linear-gradient(90deg,#6366f1,#3b82f6);color:#fff;border:none;padding:10px 20px;border-radius:9px;font-weight:700;cursor:pointer">Save</button> <span id="saved" style="color:var(--ok);font-weight:700;margin-left:8px"></span></div></div></div>';
  document.getElementById('save').onclick=async()=>{try{const r=await fetch('/api/settings'+location.search,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({alerts:{webhook:document.getElementById('wh').value.trim()}})});document.getElementById('saved').textContent=r.ok?'✓ Saved':'Failed';setTimeout(()=>document.getElementById('saved').textContent='',2500);}catch(e){}};
}
function row(t,tag,file,rule,detail){return '<tr><td class="time">'+t+'</td><td>'+tag+'</td><td>'+file+'</td><td>'+rule+'</td><td>'+detail+'</td></tr>';}
function tableCard(title,heads,rows){return '<div class="panel" style="margin-bottom:16px"><h3>'+esc(title)+'</h3><div style="overflow-x:auto"><table><tr>'+heads.map(h=>'<th>'+h+'</th>').join('')+'</tr>'+rows+'</table></div></div>';}
function emptyBox(big,title,sub){return '<div class="panel"><div class="empty"><div class="big">'+big+'</div><b>'+title+'</b><div style="margin-top:6px">'+sub+'</div></div></div>';}
document.querySelectorAll('.tab').forEach(t=>t.onclick=()=>{document.querySelectorAll('.tab').forEach(x=>x.classList.remove('active'));t.classList.add('active');for(const p of ['live','scans','proxy','mcp','settings'])document.getElementById('panel-'+p).classList.add('hide');document.getElementById('panel-'+t.dataset.t).classList.remove('hide');if(t.dataset.t==='settings')renderSettings();});
document.querySelectorAll('#rangeSeg button').forEach(b=>b.onclick=()=>{document.querySelectorAll('#rangeSeg button').forEach(x=>x.classList.remove('on'));b.classList.add('on');RANGE=b.dataset.r;renderAll();});
function renderMcp(){
  const el=document.getElementById('panel-mcp');if(!el)return;
  const evs=(DATA.mcp||[]).filter(e=>inRange(e.ts));
  if(!evs.length){el.innerHTML=emptyBox('🔌','No MCP activity in range','Run <code>astward guard</code>, then use your AI agent. Tool calls show here.');return;}
  let rows='';
  for(const e of evs.slice().reverse()){
    const actClass=e.action==='block'?'t-blocked':e.action==='redact'?'t-flagged':e.action==='flag'?'t-warn':'t-clean';
    const act='<span class="tag '+actClass+'">'+esc(e.action)+'</span>';
    const dir=e.dir==='inbound'?'← in':'→ out';
    rows+=row(fmtTime(e.ts),act,'<span class="file">'+esc(e.server||'')+'</span> <span style="color:var(--mut)">'+esc(dir)+'</span>','<code>'+esc(e.tool||e.method||'')+'</code>',esc(e.reason||''));
  }
  el.innerHTML=tableCard('MCP tool calls — inspected by Astward Guard',['Time','Action','Server','Tool','Detail'],rows);
}
function renderAll(){renderStats();renderTrend();renderSeverity();renderTopRules();renderTopFiles();renderLive();renderScans();renderProxy();renderMcp();}
async function load(){try{const r=await fetch('/api/data'+location.search);DATA=await r.json();}catch(e){}renderAll();}
document.getElementById('reportLink').href='/api/report'+location.search;
load();setInterval(load,4000);
</script></body></html>`;
