// src/dashboard/page.js
// Premium, interactive Astward security console. Zero dependencies — inline CSS,
// SVG charts, dark/light themes, live triage, quarantine diff modal, and policy editor.

export const PAGE = String.raw`<!doctype html><html lang="en" data-theme="dark"><head><meta charset="utf8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Astward — Security Console</title>
<style>
  :root{
    --bg:#0b1020;--bg2:#11172d;--card:#141b33;--card2:#192240;--ink:#e2e8f0;--mut:#94a3b8;
    --line:rgba(148,163,184,.14);--soft:rgba(15,23,42,.55);
    --block:#f43f5e;--warn:#f59e0b;--ok:#10b981;--info:#38bdf8;--accent:#818cf8;--accent2:#22d3ee;
    --shadow:0 12px 32px rgba(2,6,23,.45);--codebg:rgba(129,140,248,.14);
  }
  [data-theme="light"]{
    --bg:#f1f5f9;--bg2:#e2e8f0;--card:#ffffff;--card2:#f8fafc;--ink:#0f172a;--mut:#64748b;
    --line:#e2e8f0;--soft:#f8fafc;
    --block:#e11d48;--warn:#d97706;--ok:#059669;--info:#0284c7;--accent:#4f46e5;--accent2:#0891b2;
    --shadow:0 8px 24px rgba(15,23,42,.07);--codebg:#eef2ff;
  }
  *{box-sizing:border-box}
  body{margin:0;font:13.5px/1.55 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
    color:var(--ink);min-height:100vh;background:
      radial-gradient(900px 420px at 8% -10%, rgba(99,102,241,.22), transparent 60%),
      radial-gradient(800px 400px at 95% 0%, rgba(34,211,238,.16), transparent 55%),
      var(--bg)}
  header{position:sticky;top:0;z-index:30;backdrop-filter:blur(14px);
    background:rgba(11,16,32,.78);border-bottom:1px solid var(--line);padding:13px 24px;
    display:flex;align-items:center;gap:14px;flex-wrap:wrap}
  [data-theme="light"] header{background:rgba(255,255,255,.86)}
  .brand{display:flex;align-items:center;gap:11px}
  .logo{width:36px;height:36px;border-radius:11px;display:grid;place-items:center;font-size:18px;
    background:linear-gradient(135deg,#6366f1,#06b6d4);color:#fff;box-shadow:0 6px 18px rgba(99,102,241,.35)}
  .brand h1{margin:0;font-size:17px;font-weight:800;letter-spacing:-.02em;display:flex;align-items:center;gap:8px}
  .proj{font-size:11.5px;color:var(--mut);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .hright{margin-left:auto;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
  .live-pill{display:inline-flex;align-items:center;gap:7px;padding:6px 11px;border-radius:999px;font-size:11.5px;font-weight:700;border:1px solid var(--line);background:var(--card)}
  .dot{width:8px;height:8px;border-radius:50%;background:var(--ok);animation:pulse 1.8s infinite}
  @keyframes pulse{0%{box-shadow:0 0 0 0 rgba(16,185,129,.55)}70%{box-shadow:0 0 0 8px rgba(16,185,129,0)}100%{box-shadow:0 0 0 0 rgba(16,185,129,0)}}
  .btn{border:1px solid var(--line);background:var(--card);color:var(--ink);padding:7px 13px;border-radius:9px;
    font-weight:700;font-size:12px;cursor:pointer;display:inline-flex;align-items:center;gap:6px;text-decoration:none;transition:.15s}
  .btn:hover{border-color:var(--accent);transform:translateY(-1px)}
  .btn.primary{background:linear-gradient(135deg,#6366f1,#06b6d4);color:#fff;border-color:transparent;box-shadow:0 4px 14px rgba(99,102,241,.35)}
  .btn.danger{background:rgba(244,63,94,.14);color:var(--block);border-color:rgba(244,63,94,.35)}
  .btn.sm{padding:4px 9px;font-size:11.5px;border-radius:7px}
  .btn:disabled{opacity:.55;cursor:not-allowed;transform:none}
  .wrap{padding:22px 24px 40px;max-width:1320px;margin:0 auto}
  .posture{display:grid;grid-template-columns:280px 1fr;gap:16px;margin-bottom:18px}
  @media(max-width:960px){.posture{grid-template-columns:1fr}}
  .card{background:var(--card);border:1px solid var(--line);border-radius:16px;box-shadow:var(--shadow);overflow:hidden}
  .score-card{padding:18px 20px;display:flex;align-items:center;gap:16px}
  .score-meta h2{margin:0;font-size:14px;font-weight:800}
  .score-meta p{margin:4px 0 0;font-size:12px;color:var(--mut)}
  .health-grid{padding:16px 20px;display:grid;grid-template-columns:repeat(4,1fr);gap:12px;align-items:center}
  @media(max-width:860px){.health-grid{grid-template-columns:1fr 1fr}}
  .hpill{background:var(--card2);border:1px solid var(--line);border-radius:12px;padding:12px 14px}
  .hpill .hl{font-size:10.5px;text-transform:uppercase;letter-spacing:.5px;color:var(--mut);font-weight:700}
  .hpill .hv{font-size:13.5px;font-weight:800;margin-top:4px;display:flex;align-items:center;gap:6px}
  .hpill .hs{font-size:11px;color:var(--mut);margin-top:2px}
  .toolbar{display:flex;align-items:center;gap:10px;margin-bottom:16px;flex-wrap:wrap}
  .seg{display:inline-flex;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:3px}
  .seg button{border:none;background:transparent;padding:6px 13px;border-radius:7px;font-weight:700;font-size:12px;color:var(--mut);cursor:pointer}
  .seg button.on{background:linear-gradient(135deg,#6366f1,#3b82f6);color:#fff}
  .stats{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:18px}
  @media(max-width:860px){.stats{grid-template-columns:1fr 1fr}}
  .stat{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px 18px;position:relative;overflow:hidden}
  .stat .n{font-size:28px;font-weight:800;line-height:1}
  .stat .l{font-size:11px;color:var(--mut);text-transform:uppercase;letter-spacing:.5px;font-weight:700;margin-top:6px}
  .stat .d{font-size:11.5px;margin-top:6px;font-weight:600}
  .grid2{display:grid;grid-template-columns:1.45fr 1fr;gap:16px;margin-bottom:18px}
  @media(max-width:900px){.grid2{grid-template-columns:1fr}}
  .panel h3{margin:0;padding:14px 18px 0;font-size:13px;font-weight:800;display:flex;justify-content:space-between;align-items:center}
  .panel h3 .hint{font-size:11px;color:var(--mut);font-weight:600}
  .panel .body{padding:14px 18px 18px}
  .tabs{display:flex;gap:8px;margin-bottom:14px;flex-wrap:wrap}
  .tab{padding:8px 15px;border-radius:999px;border:1px solid var(--line);background:var(--card);cursor:pointer;font-weight:700;font-size:12px;color:var(--mut)}
  .tab.active{color:#fff;background:linear-gradient(135deg,#6366f1,#06b6d4);border-color:transparent}
  .filters{display:flex;gap:10px;padding:14px 18px;border-bottom:1px solid var(--line);flex-wrap:wrap;align-items:center;background:var(--card2)}
  input,select,textarea{background:var(--bg);color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:7px 11px;font:inherit;font-size:12.5px;outline:none}
  input:focus,select:focus,textarea:focus{border-color:var(--accent)}
  table{width:100%;border-collapse:collapse}
  td,th{text-align:left;padding:10px 16px;border-bottom:1px solid var(--line);font-size:12.5px;vertical-align:top}
  th{color:var(--mut);font-weight:700;font-size:10.5px;text-transform:uppercase;letter-spacing:.5px;background:var(--soft)}
  tr.row-click{cursor:pointer}
  tr.row-click:hover td{background:rgba(129,140,248,.05)}
  tr.detail-row td{background:var(--card2);padding:12px 18px}
  .tag{display:inline-block;padding:2px 9px;border-radius:999px;font-size:10.5px;font-weight:800;text-transform:uppercase}
  .t-block,.t-blocked{background:rgba(244,63,94,.16);color:var(--block)}
  .t-warn,.t-warned{background:rgba(245,158,11,.16);color:var(--warn)}
  .t-clean,.t-allow{background:rgba(16,185,129,.16);color:var(--ok)}
  .t-flagged,.t-redact{background:rgba(249,115,22,.18);color:#fb923c}
  .t-inbound{background:rgba(56,189,248,.16);color:var(--info)}
  .t-outbound{background:rgba(129,140,248,.16);color:var(--accent)}
  code{color:var(--accent);background:var(--codebg);padding:2px 6px;border-radius:5px;font-size:11.5px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
  .mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
  .time{color:var(--mut);font-variant-numeric:tabular-nums;font-size:11.5px;white-space:nowrap}
  .empty{padding:40px;text-align:center;color:var(--mut)}
  .empty .big{font-size:30px;margin-bottom:6px}
  .hide{display:none!important}
  .bar-row{display:flex;align-items:center;gap:10px;margin:8px 0}
  .bar-row .lbl{width:140px;font-size:12px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .bar-track{flex:1;height:8px;background:var(--soft);border-radius:6px;overflow:hidden}
  .bar-fill{height:100%;border-radius:6px;background:linear-gradient(90deg,#6366f1,#22d3ee)}
  .bar-row .val{width:34px;text-align:right;font-size:12px;font-weight:700;color:var(--mut)}
  .legend{display:flex;gap:14px;flex-wrap:wrap;margin-top:8px;font-size:11.5px;color:var(--mut)}
  .legend span{display:flex;align-items:center;gap:6px}
  .dotc{width:9px;height:9px;border-radius:3px;display:inline-block}
  .settings-grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}
  @media(max-width:860px){.settings-grid{grid-template-columns:1fr}}
  .field{margin-bottom:12px}
  .field label{display:block;font-size:11.5px;font-weight:700;color:var(--mut);margin-bottom:5px;text-transform:uppercase;letter-spacing:.4px}
  .modal-bg{position:fixed;inset:0;background:rgba(2,6,23,.72);backdrop-filter:blur(4px);display:grid;place-items:center;z-index:60;padding:18px}
  .modal{background:var(--card);border:1px solid var(--line);border-radius:16px;max-width:680px;width:100%;box-shadow:var(--shadow);overflow:hidden}
  .modal-h{padding:15px 20px;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;align-items:center;font-weight:800}
  .modal-b{padding:18px 20px;max-height:65vh;overflow:auto}
  .modal-f{padding:13px 20px;border-top:1px solid var(--line);display:flex;justify-content:flex-end;gap:8px;background:var(--card2)}
  pre.diff{background:var(--bg);border:1px solid var(--line);border-radius:10px;padding:12px;overflow:auto;font-size:12px;line-height:1.5;margin:0}
  .toast{position:fixed;right:20px;bottom:20px;background:var(--card2);border:1px solid var(--accent);color:var(--ink);
    padding:10px 16px;border-radius:11px;box-shadow:var(--shadow);font-weight:700;font-size:12.5px;z-index:80}
</style></head><body>
<header>
  <div class="brand">
    <div class="logo">🛡️</div>
    <div>
      <h1>Astward <span style="font-size:11px;padding:2px 8px;border-radius:999px;background:var(--codebg);color:var(--accent);font-weight:700">CONSOLE</span></h1>
      <div class="proj" id="projPath">loading…</div>
    </div>
  </div>
  <div class="hright">
    <div class="live-pill"><span class="dot"></span> <span id="watchState">Live</span></div>
    <button class="btn primary" id="btnScan">🔍 Scan Now</button>
    <button class="btn" id="btnDiffScan">⚡ Diff Scan</button>
    <a class="btn" id="exportHtml" href="/api/export?format=html">⬇ HTML</a>
    <a class="btn" id="exportSarif" href="/api/export?format=sarif">⬇ SARIF</a>
    <button class="btn" id="themeBtn" title="Toggle theme">🌗</button>
  </div>
</header>

<div class="wrap">
  <div class="posture">
    <div class="card score-card" id="scoreCard"></div>
    <div class="card health-grid" id="healthGrid"></div>
  </div>

  <div class="toolbar">
    <div class="seg" id="rangeSeg">
      <button data-r="today">Today</button>
      <button data-r="week" class="on">Week</button>
      <button data-r="month">Month</button>
      <button data-r="all">All</button>
    </div>
    <div style="font-size:12px;color:var(--mut)" id="lastUpdated"></div>
    <div style="margin-left:auto;font-size:11.5px;color:var(--mut)">Shortcut: <code>/</code> search</div>
  </div>

  <div class="stats" id="stats"></div>

  <div class="grid2">
    <div class="card panel"><h3>Findings over time <span class="hint" id="trendHint"></span></h3>
      <div class="body"><div id="trend"></div>
        <div class="legend"><span><i class="dotc" style="background:var(--block)"></i> Blocked</span><span><i class="dotc" style="background:var(--warn)"></i> Warnings</span></div>
      </div></div>
    <div class="card panel"><h3>Severity breakdown</h3>
      <div class="body" id="severity" style="display:flex;align-items:center;gap:18px;justify-content:center;min-height:175px"></div></div>
  </div>

  <div class="grid2">
    <div class="card panel"><h3>Top rules triggered</h3><div class="body" id="topRules"></div></div>
    <div class="card panel"><h3>Files with most findings</h3><div class="body" id="topFiles"></div></div>
  </div>

  <div class="tabs">
    <div class="tab active" data-t="triage">🛡️ Findings &amp; Triage</div>
    <div class="tab" data-t="live">⚡ Live Watcher</div>
    <div class="tab" data-t="scans">📜 Scan History</div>
    <div class="tab" data-t="proxy">🌐 LLM Proxy</div>
    <div class="tab" data-t="mcp">🔌 MCP Guard</div>
    <div class="tab" data-t="settings">⚙️ Settings &amp; Policy</div>
  </div>

  <div id="panel-triage"></div>
  <div id="panel-live" class="hide"></div>
  <div id="panel-scans" class="hide"></div>
  <div id="panel-proxy" class="hide"></div>
  <div id="panel-mcp" class="hide"></div>
  <div id="panel-settings" class="hide"></div>

  <div style="text-align:center;font-size:12px;color:var(--mut);padding:22px 0 4px">
    Astward — local-first AI coding security · <a href="https://vivelytech.com" rel="noreferrer" style="color:inherit">Vively Technology Solutions</a>
  </div>
</div>

<div id="modalRoot" class="hide"></div>
<div id="toastRoot" class="hide toast"></div>

<script>
let DATA={scans:[],live:[],proxy:[],mcp:[],status:{}};
let RANGE="week";
let FILTER={q:"",action:"all",scanner:"all"};
let OPEN_ROW=-1;
let ACTIVE_TAB="triage";

const tok=()=>location.search;
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function fmtTime(ts){try{return new Date(ts).toLocaleTimeString();}catch{return ts;}}
function toast(msg){const el=document.getElementById("toastRoot");el.textContent=msg;el.classList.remove("hide");clearTimeout(el._t);el._t=setTimeout(()=>el.classList.add("hide"),3000);}

// Theme persistence
(function(){
  const saved=localStorage.getItem("astward-theme");
  if(saved==="light"||saved==="dark")document.documentElement.setAttribute("data-theme",saved);
})();
document.getElementById("themeBtn").onclick=()=>{
  const cur=document.documentElement.getAttribute("data-theme")==="light"?"dark":"light";
  document.documentElement.setAttribute("data-theme",cur);
  localStorage.setItem("astward-theme",cur);
};

function rangeStart(){const now=Date.now();if(RANGE==="today")return now-864e5;if(RANGE==="week")return now-7*864e5;if(RANGE==="month")return now-30*864e5;return 0;}
function inRange(ts){return new Date(ts).getTime()>=rangeStart();}

function latestFindings(){
  const out=[];
  const latestScan=DATA.scans.find(r=>inRange(r.startedAt));
  if(latestScan){for(const f of (latestScan.findings||[]))out.push({...f,ts:latestScan.startedAt});}
  const latestTs=latestScan?new Date(latestScan.startedAt).getTime():0;
  for(const e of DATA.live){if(!inRange(e.ts))continue;if(latestTs&&new Date(e.ts).getTime()<=latestTs)continue;for(const f of (e.findings||[]))out.push({...f,ts:e.ts});}
  return out;
}

function renderPosture(){
  const st=DATA.status||{};
  document.getElementById("projPath").textContent=st.project||"";
  document.getElementById("watchState").textContent=st.watcherRunning?"Watcher Active":"Dashboard Live";

  const fs=latestFindings();
  const blocked=fs.filter(f=>f.action==="block").length;
  const warns=fs.filter(f=>f.action==="warn").length;
  let score=100;
  score-=Math.min(55,blocked*15);
  score-=Math.min(20,warns*4);
  if(st.gitRepo&&!st.hooksInstalled)score-=10;
  if(!st.envGitignored)score-=5;
  if((st.discoveredServers||[]).length>0&&(st.guardedServers||[]).length===0)score-=5;
  score=Math.max(0,score);

  const col=score>=85?"var(--ok)":score>=60?"var(--warn)":"var(--block)";
  const R=34,C=2*Math.PI*R,len=(score/100)*C;
  document.getElementById("scoreCard").innerHTML=
    '<svg width="86" height="86" viewBox="0 0 86 86"><circle cx="43" cy="43" r="'+R+'" fill="none" stroke="var(--line)" stroke-width="8"/>'+
    '<circle cx="43" cy="43" r="'+R+'" fill="none" stroke="'+col+'" stroke-width="8" stroke-linecap="round" stroke-dasharray="'+len+' '+C+'" transform="rotate(-90 43 43)"/>'+
    '<text x="43" y="48" text-anchor="middle" font-size="20" font-weight="800" fill="var(--ink)">'+score+'</text></svg>'+
    '<div class="score-meta"><h2>Security Posture</h2><p>'+(blocked?blocked+' blocker(s) need attention':'No active blockers detected')+'</p></div>';

  const disc=(st.discoveredServers||[]).length,guard=(st.guardedServers||[]).length;
  document.getElementById("healthGrid").innerHTML=
    hpill("Watcher",st.watcherRunning?"Active":"Stopped",st.watcherRunning?"var(--ok)":"var(--mut)","Live file scan on save")+
    hpill("Commit Hook",st.hooksInstalled?"Installed":"Not installed",st.hooksInstalled?"var(--ok)":"var(--warn)",st.gitRepo?"astward init / install-hooks":"No .git repo")+
    hpill("MCP Guard",guard+"/"+disc+" guarded",guard>0?"var(--ok)":"var(--mut)","Tool-call firewall")+
    hpill("Shield / Guard",esc((st.proxyMode||"redact")+" / "+(st.guardMode||"warn")),"var(--info)","Proxy / MCP policy");
}
function hpill(label,val,col,sub){
  return '<div class="hpill"><div class="hl">'+esc(label)+'</div><div class="hv"><span style="width:8px;height:8px;border-radius:50%;background:'+col+'"></span>'+esc(val)+'</div><div class="hs">'+esc(sub)+'</div></div>';
}

function renderStats(){
  const fs=latestFindings();
  const blocked=fs.filter(f=>f.action==="block").length;
  const warns=fs.filter(f=>f.action==="warn").length;
  const files=new Set(fs.map(f=>f.file)).size;
  document.getElementById("stats").innerHTML=
    card(fs.length,"Active findings","var(--accent)",fs.length===0?"All clear":"Across latest scan + saves")+
    card(blocked,"Blocked","var(--block)",blocked>0?"Needs remediation":"None blocking")+
    card(warns,"Warnings","var(--warn)","Review before shipping")+
    card(files,"Files affected","var(--ok)","Distinct files");
  document.getElementById("lastUpdated").textContent="Updated "+new Date().toLocaleTimeString();
}
function card(n,l,col,sub){
  return '<div class="stat"><div class="n" style="color:'+col+'">'+n+'</div><div class="l">'+esc(l)+'</div><div class="d" style="color:var(--mut)">'+esc(sub)+'</div></div>';
}

function renderTrend(){
  const el=document.getElementById("trend");
  const days=RANGE==="today"?1:RANGE==="week"?7:30;
  const buckets=[];const now=new Date();now.setHours(0,0,0,0);
  for(let i=days-1;i>=0;i--){const d=new Date(now);d.setDate(d.getDate()-i);buckets.push({d,block:0,warn:0});}
  for(const f of latestFindings()){const t=new Date(f.ts);t.setHours(0,0,0,0);const b=buckets.find(x=>x.d.getTime()===t.getTime());if(b){if(f.action==="block")b.block++;else if(f.action==="warn")b.warn++;}}
  const W=620,H=165,P=24,max=Math.max(1,...buckets.map(b=>Math.max(b.block,b.warn)));
  const x=i=>P+(i*(W-2*P)/Math.max(1,buckets.length-1)),y=v=>H-P-(v*(H-2*P)/max);
  const line=(key,col)=>{if(buckets.length===1)return '<circle cx="'+x(0)+'" cy="'+y(buckets[0][key])+'" r="4" fill="'+col+'"/>';
    const p=buckets.map((b,i)=>(i===0?"M":"L")+x(i)+" "+y(b[key])).join(" ");
    const dots=buckets.map((b,i)=>'<circle cx="'+x(i)+'" cy="'+y(b[key])+'" r="3" fill="'+col+'"/>').join("");
    return '<path d="'+p+'" fill="none" stroke="'+col+'" stroke-width="2.5"/>'+dots;};
  let grid="";for(let g=0;g<=3;g++){const yy=P+g*(H-2*P)/3;grid+='<line x1="'+P+'" y1="'+yy+'" x2="'+(W-P)+'" y2="'+yy+'" stroke="var(--line)"/>';}
  el.innerHTML='<svg viewBox="0 0 '+W+' '+H+'" width="100%" height="175">'+grid+line("warn","#f59e0b")+line("block","#f43f5e")+'</svg>';
  document.getElementById("trendHint").textContent=latestFindings().length+" active";
}

function renderSeverity(){
  const fs=latestFindings();const sev={critical:0,high:0,medium:0,low:0};
  for(const f of fs){let s=(f.severity||(f.action==="block"?"high":"low")).toLowerCase();if(!(s in sev))s="medium";sev[s]++;}
  const total=Object.values(sev).reduce((a,b)=>a+b,0)||1;
  const cols={critical:"#e11d48",high:"#f43f5e",medium:"#f59e0b",low:"#10b981"};
  let off=0,segs="";const R=54,C=2*Math.PI*R;
  for(const k of ["critical","high","medium","low"]){const len=sev[k]/total*C;
    if(len>0)segs+='<circle cx="70" cy="70" r="'+R+'" fill="none" stroke="'+cols[k]+'" stroke-width="18" stroke-dasharray="'+len+' '+(C-len)+'" stroke-dashoffset="'+(-off)+'" transform="rotate(-90 70 70)"/>';off+=len;}
  const legend=Object.entries(sev).map(([k,v])=>'<div style="display:flex;align-items:center;gap:8px;margin:5px 0;font-size:12.5px"><i class="dotc" style="background:'+cols[k]+'"></i><b style="text-transform:capitalize">'+k+'</b><span style="color:var(--mut);margin-left:auto">'+v+'</span></div>').join("");
  document.getElementById("severity").innerHTML='<svg width="140" height="140">'+segs+'<text x="70" y="66" text-anchor="middle" font-size="25" font-weight="800" fill="var(--ink)">'+fs.length+'</text><text x="70" y="86" text-anchor="middle" font-size="11" fill="var(--mut)">findings</text></svg><div style="min-width:135px">'+legend+'</div>';
}

function renderBars(elId,counts,isFile){
  const el=document.getElementById(elId);
  const top=Object.entries(counts).sort((a,b)=>b[1]-a[1]).slice(0,6);const max=Math.max(1,...top.map(t=>t[1]));
  if(!top.length){el.innerHTML='<div class="empty" style="padding:20px">No findings in range</div>';return;}
  el.innerHTML=top.map(([k,n])=>{const lbl=isFile&&k.length>28?"…"+k.slice(-27):k;return '<div class="bar-row"><span class="lbl" title="'+esc(k)+'">'+esc(lbl)+'</span><span class="bar-track"><span class="bar-fill" style="width:'+(n/max*100)+'%"></span></span><span class="val">'+n+'</span></div>';}).join("");
}

function renderTop(){
  const rules={},files={};
  for(const f of latestFindings()){if(f.rule)rules[f.rule]=(rules[f.rule]||0)+1;if(f.file)files[f.file]=(files[f.file]||0)+1;}
  renderBars("topRules",rules,false);
  renderBars("topFiles",files,true);
}

function renderTriage(){
  const el=document.getElementById("panel-triage");
  const all=latestFindings();
  const q=FILTER.q.toLowerCase();
  const filtered=all.filter(f=>{
    if(FILTER.action!=="all"&&f.action!==FILTER.action)return false;
    if(FILTER.scanner!=="all"&&f.scanner!==FILTER.scanner)return false;
    if(q&&!((f.file||"").toLowerCase().includes(q)||(f.rule||"").toLowerCase().includes(q)||(f.description||"").toLowerCase().includes(q)))return false;
    return true;
  });

  const bar='<div class="filters">'+
    '<input id="searchBox" placeholder="Search file, rule, or detail… (/)" style="min-width:240px;flex:1" value="'+esc(FILTER.q)+'"/>'+
    '<select id="fAction"><option value="all">All actions</option><option value="block">Block only</option><option value="warn">Warn only</option></select>'+
    '<select id="fScanner"><option value="all">All scanners</option><option value="secrets">Secrets</option><option value="exec">Exec patterns</option><option value="code">Code (Semgrep)</option><option value="vulns">Dependencies</option></select>'+
    '<span style="font-size:12px;color:var(--mut)">'+filtered.length+' of '+all.length+'</span></div>';

  if(!filtered.length){
    el.innerHTML='<div class="card">'+bar+(all.length?emptyInner("🔎","No matching findings","Try clearing your search or filters."):emptyInner("🛡️","Codebase is clean","Click <b>Scan Now</b> anytime to re-scan."))+'</div>';
  } else {
    let rows="";
    filtered.forEach((f,idx)=>{
      const conf=typeof f.confidence==="number"?Math.round(f.confidence*100)+"%":"—";
      rows+='<tr class="row-click" data-idx="'+idx+'">'+
        '<td><span class="tag t-'+esc(f.action)+'">'+esc(f.action)+'</span></td>'+
        '<td><code>'+esc(f.scanner)+'</code></td>'+
        '<td class="mono">'+esc(f.file)+':'+esc(f.line||"-")+'</td>'+
        '<td><code>'+esc(f.rule)+'</code></td>'+
        '<td>'+esc(f.description)+'</td>'+
        '<td>'+esc(conf)+'</td></tr>';
      if(OPEN_ROW===idx){
        rows+='<tr class="detail-row"><td colspan="6">'+
          '<div style="display:flex;gap:14px;flex-wrap:wrap;align-items:center;justify-content:space-between">'+
          '<div style="flex:1;min-width:260px">'+
          (f.snippet?'<div style="margin-bottom:6px"><span style="color:var(--mut)">Snippet:</span> <code>'+esc(f.snippet)+'</code></div>':'')+
          (f.fix?'<div style="color:var(--info)"><b>Fix:</b> '+esc(f.fix)+'</div>':'')+
          '</div><div style="display:flex;gap:8px;flex-wrap:wrap">'+
          (f.scanner==="secrets"?'<button class="btn primary sm act-quar" data-idx="'+idx+'">📦 Quarantine to .env</button>':'')+
          '<button class="btn sm act-ign-file" data-idx="'+idx+'">🙈 Ignore in file</button>'+
          '<button class="btn danger sm act-ign-rule" data-idx="'+idx+'">🚫 Disable rule</button>'+
          '</div></div></td></tr>';
      }
    });
    el.innerHTML='<div class="card">'+bar+'<div style="overflow-x:auto"><table><tr><th>Action</th><th>Scanner</th><th>Location</th><th>Rule</th><th>Description</th><th>Confidence</th></tr>'+rows+'</table></div></div>';
  }

  const sb=document.getElementById("searchBox");
  sb.oninput=()=>{FILTER.q=sb.value;OPEN_ROW=-1;renderTriage();const n=document.getElementById("searchBox");n.focus();n.setSelectionRange(n.value.length,n.value.length);};
  const fa=document.getElementById("fAction");fa.value=FILTER.action;fa.onchange=()=>{FILTER.action=fa.value;OPEN_ROW=-1;renderTriage();};
  const fs=document.getElementById("fScanner");fs.value=FILTER.scanner;fs.onchange=()=>{FILTER.scanner=fs.value;OPEN_ROW=-1;renderTriage();};

  el.querySelectorAll("tr.row-click").forEach(tr=>tr.onclick=()=>{
    const i=Number(tr.dataset.idx);OPEN_ROW=OPEN_ROW===i?-1:i;renderTriage();
  });
  el.querySelectorAll(".act-quar").forEach(b=>b.onclick=(e)=>{e.stopPropagation();openQuarantineModal(filtered[Number(b.dataset.idx)]);});
  el.querySelectorAll(".act-ign-file").forEach(b=>b.onclick=async(e)=>{
    e.stopPropagation();const f=filtered[Number(b.dataset.idx)];
    await ignoreFinding({type:"rule-file",rule:f.rule,file:f.file});
  });
  el.querySelectorAll(".act-ign-rule").forEach(b=>b.onclick=async(e)=>{
    e.stopPropagation();const f=filtered[Number(b.dataset.idx)];
    await ignoreFinding({type:"disable-rule",rule:f.rule});
  });
}

async function openQuarantineModal(finding){
  try{
    const r=await fetch("/api/quarantine"+tok(),{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({finding,apply:false})});
    const j=await r.json();
    const mr=document.getElementById("modalRoot");mr.classList.remove("hide");
    const canApply=j.ok&&j.result&&j.result.changes&&j.result.changes.length>0;
    const msg=canApply?('<pre class="diff">'+esc(j.diff)+'</pre><p style="font-size:12px;color:var(--warn);margin-top:10px">After applying, open <code>.env</code> and paste the real secret value back in.</p>'):
      ('<p style="color:var(--warn)">Cannot auto-rewrite this line: '+esc(j.result?.skipped?.[0]?.reason||j.error||"unsupported format")+'</p>');
    mr.innerHTML='<div class="modal-bg"><div class="modal"><div class="modal-h"><span>📦 Quarantine Preview</span><button class="btn sm" id="mClose">✕</button></div><div class="modal-b">'+msg+'</div><div class="modal-f"><button class="btn" id="mCancel">Cancel</button>'+(canApply?'<button class="btn primary" id="mApply">Apply Quarantine</button>':'')+'</div></div></div>';
    document.getElementById("mClose").onclick=document.getElementById("mCancel").onclick=()=>mr.classList.add("hide");
    if(canApply){
      document.getElementById("mApply").onclick=async()=>{
        const r2=await fetch("/api/quarantine"+tok(),{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({finding,apply:true})});
        mr.classList.add("hide");
        if(r2.ok){toast("✓ Secret moved to .env reference");await load();}else toast("Failed to quarantine");
      };
    }
  }catch{toast("Quarantine preview failed");}
}

async function ignoreFinding(payload){
  const r=await fetch("/api/ignore"+tok(),{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});
  if(r.ok){OPEN_ROW=-1;toast("✓ Updated .astwardrc.json ignore rules");await load();}else toast("Failed to update ignore rules");
}

function renderLive(){
  const el=document.getElementById("panel-live");const evs=DATA.live.filter(e=>inRange(e.ts));
  if(!evs.length){el.innerHTML=emptyBox("⚡","No file activity in range","Save a file while Astward watcher is running.");return;}
  let rows="";for(const e of evs){const tag='<span class="tag t-'+esc(e.status)+'">'+esc(e.status)+'</span>';
    if(e.findings&&e.findings.length){for(const f of e.findings)rows+=row(fmtTime(e.ts),tag,'<span class="mono">'+esc(e.file)+'</span>:'+esc(f.line||"-"),'<code>'+esc(f.rule)+'</code>',esc(f.description));}
    else rows+=row(fmtTime(e.ts),tag,'<span class="mono">'+esc(e.file)+'</span>',"—","Clean");}
  el.innerHTML=tableCard("Live file watcher feed",["Time","Status","File","Rule","Detail"],rows);
}

function renderScans(){
  const el=document.getElementById("panel-scans");const runs=DATA.scans.filter(r=>inRange(r.startedAt));
  if(!runs.length){el.innerHTML=emptyBox("📜","No scans in range","Click Scan Now above or run <code>astward scan</code>.");return;}
  let html="";for(const run of runs){let rows="";
    if(!run.findings.length)rows='<tr><td colspan="5" class="empty" style="padding:18px">Clean ✓</td></tr>';
    for(const f of run.findings)rows+=row("",'<span class="tag t-'+esc(f.action)+'">'+esc(f.action)+'</span>','<span class="mono">'+esc(f.file)+'</span>:'+esc(f.line||"-"),'<code>'+esc(f.rule)+'</code>',esc(f.description));
    html+=tableCard(new Date(run.startedAt).toLocaleString()+" — "+run.counts.total+" findings · "+run.counts.blocked+" blocked",["","Action","File","Rule","Detail"],rows);}
  el.innerHTML=html;
}

function renderProxy(){
  const el=document.getElementById("panel-proxy");const evs=DATA.proxy.filter(e=>inRange(e.ts));
  if(!evs.length){el.innerHTML=emptyBox("🌐","No LLM proxy traffic in range","Run <code>astward shield</code> to inspect agent prompts and responses.");return;}
  let rows="";for(const e of evs){const dir='<span class="tag t-'+esc(e.direction)+'">'+esc(e.direction)+'</span>';
    const act='<span class="tag t-'+(e.action==="blocked"?"blocked":e.action==="flagged"?"flagged":"warn")+'">'+esc(e.action)+'</span>';
    const list=e.findings&&e.findings.length?e.findings:[{rule:e.provider||"tunnel",description:e.host||"TLS tunnel"}];
    for(const f of list)rows+=row(fmtTime(e.ts),dir+" "+act,'<code>'+esc(f.rule)+'</code>',esc(e.provider||""),esc(f.description));}
  el.innerHTML=tableCard("LLM proxy & shield events",["Time","Direction / Action","Rule","Provider","Detail"],rows);
}

function renderMcp(){
  const el=document.getElementById("panel-mcp");
  const st=DATA.status||{};
  const guarded=st.guardedServers||[],disc=st.discoveredServers||[];
  let top='<div class="card" style="margin-bottom:16px;padding:16px 20px"><div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px"><div><b>MCP Servers</b> <span style="color:var(--mut);font-size:12px">('+guarded.length+' guarded / '+disc.length+' discovered)</span></div><div style="font-size:12px;color:var(--mut)">Run <code>astward guard</code> or <code>astward guard off</code> in your project</div></div>';
  if(disc.length){
    top+='<div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px">';
    for(const s of disc){
      const isG=guarded.some(g=>g.serverName===s.name);
      top+='<span class="hpill" style="padding:7px 12px"><span style="font-weight:700">'+esc(s.name)+'</span> <span style="color:var(--mut)">('+esc(s.transport)+')</span> <span class="tag '+(isG?"t-clean":"t-warn")+'">'+(isG?"Guarded":"Unguarded")+'</span></span>';
    }
    top+='</div>';
  }
  top+='</div>';

  const evs=(DATA.mcp||[]).filter(e=>inRange(e.ts));
  if(!evs.length){el.innerHTML=top+emptyBox("🔌","No MCP tool calls logged yet","Guarded MCP tool calls appear here in real time.");return;}
  let rows="";
  for(const e of evs.slice().reverse()){
    const actClass=e.action==="block"?"t-blocked":e.action==="redact"?"t-flagged":(e.action==="flag"||e.action==="warn")?"t-warn":"t-clean";
    rows+=row(fmtTime(e.ts),'<span class="tag '+actClass+'">'+esc(e.action)+'</span>','<span class="mono">'+esc(e.server||"")+'</span> <span style="color:var(--mut)">'+(e.dir==="inbound"?"← in":"→ out")+'</span>','<code>'+esc(e.tool||e.method||"")+'</code>',esc(e.reason||""));
  }
  el.innerHTML=top+tableCard("MCP tool-call audit log",["Time","Action","Server","Tool","Detail"],rows);
}

async function renderSettings(){
  const el=document.getElementById("panel-settings");
  let s={mode:"warn",scanners:{secrets:"block",exec:"block",vulns:"warn",code:"warn",minConfidence:0.3},proxy:{mode:"redact"},guard:{mode:"warn",blockPaths:[],blockTools:[]},alerts:{webhook:""}};
  try{const r=await fetch("/api/settings"+tok());s=await r.json();}catch{}
  el.innerHTML='<div class="settings-grid">'+
    '<div class="card panel"><h3>🎯 Scanners &amp; Shield</h3><div class="body">'+
    '<div class="field"><label>Global Mode</label><select id="sMode"><option value="warn">warn</option><option value="block">block</option><option value="off">off</option></select></div>'+
    '<div class="field"><label>Secrets Scanner</label><select id="sSecrets"><option value="block">block</option><option value="warn">warn</option><option value="off">off</option></select></div>'+
    '<div class="field"><label>Exec / Clone-and-Own Scanner</label><select id="sExec"><option value="block">block</option><option value="warn">warn</option><option value="off">off</option></select></div>'+
    '<div class="field"><label>Min Confidence: <span id="confLbl">'+((s.scanners?.minConfidence??0.3).toFixed(2))+'</span></label><input id="sConf" type="range" min="0" max="1" step="0.05" value="'+(s.scanners?.minConfidence??0.3)+'" style="width:100%"/></div>'+
    '<div class="field"><label>LLM Shield / Proxy Mode</label><select id="sProxy"><option value="redact">redact</option><option value="block">block</option><option value="warn">warn</option><option value="off">off</option></select></div>'+
    '</div></div>'+
    '<div class="card panel"><h3>🔌 MCP Guard &amp; Alerts</h3><div class="body">'+
    '<div class="field"><label>MCP Guard Mode</label><select id="sGuard"><option value="warn">warn</option><option value="block">block</option><option value="off">off</option></select></div>'+
    '<div class="field"><label>Blocked MCP Paths (comma-separated)</label><input id="sPaths" style="width:100%" value="'+esc((s.guard?.blockPaths||[]).join(", "))+'"/></div>'+
    '<div class="field"><label>Blocked MCP Tools (comma-separated)</label><input id="sTools" style="width:100%" value="'+esc((s.guard?.blockTools||[]).join(", "))+'"/></div>'+
    '<div class="field"><label>Slack / Discord Webhook URL</label><input id="sWh" style="width:100%" placeholder="https://hooks.slack.com/services/..." value="'+esc(s.alerts?.webhook||"")+'"/></div>'+
    '<div class="field" style="display:flex;align-items:center;gap:8px"><input type="checkbox" id="sAllowLocal" '+(s.alerts?.allowLocal?"checked":"")+'/><label for="sAllowLocal" style="margin:0;text-transform:none;font-size:12px">Allow local / private LAN webhook destinations</label></div>'+
    '<div style="display:flex;gap:8px;margin-top:14px"><button class="btn primary" id="saveSet">💾 Save Policy</button><button class="btn" id="testWh">🔔 Test Webhook</button></div>'+
    '</div></div></div>';

  document.getElementById("sMode").value=s.mode||"warn";
  document.getElementById("sSecrets").value=s.scanners?.secrets||"block";
  document.getElementById("sExec").value=s.scanners?.exec||"block";
  document.getElementById("sProxy").value=s.proxy?.mode||"redact";
  document.getElementById("sGuard").value=s.guard?.mode||"warn";
  document.getElementById("sConf").oninput=(e)=>document.getElementById("confLbl").textContent=Number(e.target.value).toFixed(2);

  document.getElementById("saveSet").onclick=async()=>{
    const payload={
      mode:document.getElementById("sMode").value,
      scanners:{secrets:document.getElementById("sSecrets").value,exec:document.getElementById("sExec").value,minConfidence:Number(document.getElementById("sConf").value)},
      proxy:{mode:document.getElementById("sProxy").value},
      guard:{mode:document.getElementById("sGuard").value,
        blockPaths:document.getElementById("sPaths").value.split(",").map(x=>x.trim()).filter(Boolean),
        blockTools:document.getElementById("sTools").value.split(",").map(x=>x.trim()).filter(Boolean)},
      alerts:{webhook:document.getElementById("sWh").value.trim(),allowLocal:document.getElementById("sAllowLocal").checked},
    };
    const r=await fetch("/api/settings"+tok(),{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});
    const j=await r.json();
    if(j.ok){toast("✓ Policy saved to .astwardrc.json");await load();}else toast("Error: "+(j.error||"failed"));
  };
  document.getElementById("testWh").onclick=async()=>{
    const wh=document.getElementById("sWh").value.trim();
    const allowLocal=document.getElementById("sAllowLocal").checked;
    const r=await fetch("/api/test-webhook"+tok(),{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({webhook:wh,allowLocal})});
    const j=await r.json();
    toast(j.ok?"✓ Test alert delivered!":"Webhook failed: "+(j.error||"error"));
  };
}

function row(t,tag,file,rule,detail){return '<tr><td class="time">'+t+'</td><td>'+tag+'</td><td>'+file+'</td><td>'+rule+'</td><td>'+detail+'</td></tr>';}
function tableCard(title,heads,rows){return '<div class="card panel" style="margin-bottom:16px"><h3>'+esc(title)+'</h3><div style="overflow-x:auto"><table><tr>'+heads.map(h=>"<th>"+h+"</th>").join("")+'</tr>'+rows+'</table></div></div>';}
function emptyInner(big,title,sub){return '<div class="empty"><div class="big">'+big+'</div><b>'+title+'</b><div style="margin-top:6px">'+sub+'</div></div>';}
function emptyBox(big,title,sub){return '<div class="card">'+emptyInner(big,title,sub)+'</div>';}

document.querySelectorAll(".tab").forEach(t=>t.onclick=()=>{
  ACTIVE_TAB=t.dataset.t;
  document.querySelectorAll(".tab").forEach(x=>x.classList.remove("active"));t.classList.add("active");
  for(const p of ["triage","live","scans","proxy","mcp","settings"])document.getElementById("panel-"+p).classList.add("hide");
  document.getElementById("panel-"+ACTIVE_TAB).classList.remove("hide");
  if(ACTIVE_TAB==="settings")renderSettings();
});
document.querySelectorAll("#rangeSeg button").forEach(b=>b.onclick=()=>{
  document.querySelectorAll("#rangeSeg button").forEach(x=>x.classList.remove("on"));b.classList.add("on");RANGE=b.dataset.r;renderAll();
});

async function triggerScan(diff){
  const b1=document.getElementById("btnScan"),b2=document.getElementById("btnDiffScan");
  b1.disabled=b2.disabled=true;
  toast(diff?"Running diff scan…":"Running full scan…");
  try{
    const r=await fetch("/api/scan"+tok(),{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({diff})});
    const j=await r.json();
    if(j.ok){toast("✓ Scan complete: "+j.report.counts.total+" finding(s)");await load();}
    else toast("Scan failed: "+(j.error||"error"));
  }catch{toast("Scan failed");}
  finally{b1.disabled=b2.disabled=false;}
}
document.getElementById("btnScan").onclick=()=>triggerScan(false);
document.getElementById("btnDiffScan").onclick=()=>triggerScan(true);

document.addEventListener("keydown",(e)=>{
  if(e.key==="/"&&document.activeElement.tagName!=="INPUT"&&document.activeElement.tagName!=="TEXTAREA"){
    const sb=document.getElementById("searchBox");if(sb){e.preventDefault();sb.focus();}
  }
});

function renderAll(){
  renderPosture();renderStats();renderTrend();renderSeverity();renderTop();
  if(document.activeElement?.id!=="searchBox")renderTriage();
  renderLive();renderScans();renderProxy();renderMcp();
}
async function load(){
  try{const r=await fetch("/api/data"+tok());if(r.ok)DATA=await r.json();}catch{}
  renderAll();
}
document.getElementById("exportHtml").href="/api/export?format=html"+(location.search?"&"+location.search.slice(1):"");
document.getElementById("exportSarif").href="/api/export?format=sarif"+(location.search?"&"+location.search.slice(1):"");
load();setInterval(load,5000);
</script></body></html>`;
