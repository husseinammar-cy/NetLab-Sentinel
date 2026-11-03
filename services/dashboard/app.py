import json
import os
import hashlib
import threading
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HOST = "0.0.0.0"
PORT = int(os.environ.get("DASHBOARD_PORT", "8090"))
EVENTS_FILE = Path(os.environ.get(
    "NLS_EVENTS_FILE", "/data/events.jsonl"
))
STATE_DIR = Path(os.environ.get("NLS_STATE_DIR", "/state"))
INCIDENTS_FILE = STATE_DIR / "incidents.json"
INCIDENT_LOCK = threading.Lock()

AI_ANALYZER_URL = os.environ.get(
    "AI_ANALYZER_URL", "http://nls-ai-analyzer:8091"
)

HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NetLab Sentinel | SOC</title>
<style>
*{box-sizing:border-box}
body{margin:0;background:#0b1120;color:#e5edf8;font-family:Arial,sans-serif}
header{padding:24px 5%;background:#111b2e;border-bottom:1px solid #24334c}
header h1{margin:0;color:#55d6a5;font-size:25px}
header p{color:#91a4bd;margin:8px 0 0}
main{padding:28px 5%;max-width:1450px;margin:auto}
.status{color:#55d6a5;margin-bottom:22px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:16px}
.card,.panel{background:#121e32;border:1px solid #263750;border-radius:12px;padding:20px}
.card small{color:#9aacc4}
.card strong{display:block;font-size:32px;margin-top:12px}
.panel{margin-top:22px;overflow-x:auto}
h2{font-size:18px;margin-top:0}
table{width:100%;border-collapse:collapse;min-width:650px}
th,td{text-align:left;padding:13px;border-bottom:1px solid #263750;font-size:13px}
th{color:#8da5c3}
 .badge{padding:5px 9px;border-radius:20px;background:#253b51}
.alert{color:#ffb86b}
.incident{border:1px solid #30445f;background:#0e192b;border-radius:10px;padding:16px;margin:12px 0}
.incident-top{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap}
.incident h3{margin:8px 0;color:#e5edf8;font-size:16px}
.incident p{color:#9aacc4;font-size:13px;margin:7px 0}
.severity-critical{color:#ff7070}
.severity-high{color:#ffb86b}
.incident-actions{display:flex;gap:9px;flex-wrap:wrap;margin-top:12px}
.incident-actions button{border:0;border-radius:7px;padding:9px 13px;cursor:pointer;color:#07111e;background:#55d6a5;font-weight:bold}
.incident-actions button.resolve{background:#ffb86b}
.incident-actions button:disabled{opacity:.5;cursor:not-allowed}
.incident-status{color:#55d6a5;font-weight:bold}

.ai-result{
 background:#101f30;border:1px solid #39715f;border-radius:9px;
 padding:14px;margin-top:13px;white-space:pre-wrap;
 color:#d9f5e8;font-size:13px;line-height:1.7
}
.incident-actions button.ai-button{background:#82b7ff}
footer{color:#71849e;padding:24px 5%;font-size:12px}

.event-heading{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
.event-subtitle{color:#91a4bd;font-size:13px;margin:5px 0 15px}
.event-count{background:#203650;color:#9cc9ff;padding:7px 12px;border-radius:20px;font-size:12px}
.event-controls{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0 18px}
.event-controls input,.event-controls select{
 background:#0b1628;color:#e5edf8;border:1px solid #30445f;
 border-radius:8px;padding:11px;min-width:150px;flex:1
}
.event-controls input{min-width:220px}
.event-controls button,.event-footer button{
 background:#203650;color:#e5edf8;border:1px solid #395575;
 border-radius:8px;padding:10px 14px;cursor:pointer
}
.event-controls button:hover,.event-footer button:hover{background:#2b496c}
.event-table-wrap{overflow-x:auto}
.event-table-wrap table{min-width:700px}
.event-table-wrap tbody tr.event-row{cursor:pointer;transition:background .15s}
.event-table-wrap tbody tr.event-row:hover{background:#1b2b42}
.event-table-wrap td{vertical-align:middle}
.event-tag{display:inline-block;padding:5px 9px;border-radius:20px;font-size:11px;font-weight:bold}
.event-tag.critical{background:#54252e;color:#ff9292}
.event-tag.high{background:#50351f;color:#ffc17d}
.event-tag.medium{background:#493f20;color:#f3dc83}
.event-tag.low{background:#203b48;color:#8bd5e9}
.event-tag.info{background:#25364b;color:#a9c5e8}
.event-detail-row td{background:#0d192a;padding:16px;color:#b6c6da;line-height:1.8}
.event-detail-row strong{color:#55d6a5}
.event-footer{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-top:16px;flex-wrap:wrap;color:#91a4bd;font-size:13px}
.event-footer button:disabled{opacity:.4;cursor:not-allowed}
.event-empty{text-align:center;color:#91a4bd;padding:25px}
@media(max-width:650px){
 .event-controls{flex-direction:column}
 .event-controls input,.event-controls select{width:100%;min-width:0}
}


/* SSH Honeypot Command Center */
.ssh-cards{
 display:grid;
 grid-template-columns:repeat(auto-fit,minmax(160px,1fr));
 gap:13px;margin:15px 0
}
.ssh-card{
 background:#0e192b;border:1px solid #30445f;
 border-radius:10px;padding:16px
}
.ssh-card small{color:#91a4bd}
.ssh-card strong{display:block;font-size:27px;margin-top:9px}
.ssh-grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.ssh-list{display:grid;gap:9px}
.ssh-session{
 background:#0e192b;border:1px solid #30445f;
 border-radius:9px;padding:13px;cursor:pointer
}
.ssh-session:hover{background:#192a40}
.ssh-session.selected{border-color:#55d6a5}
.ssh-session p{margin:6px 0;color:#91a4bd;font-size:12px}
.ssh-badge{
 display:inline-block;padding:4px 9px;border-radius:20px;
 font-size:11px;font-weight:bold
}
.ssh-badge.high{background:#50351f;color:#ffc17d}
.ssh-badge.medium{background:#493f20;color:#f3dc83}
.ssh-badge.info{background:#25364b;color:#a9c5e8}
.ssh-detail{
 background:#0d192a;border:1px solid #30445f;
 border-radius:9px;padding:15px;min-height:120px;
 overflow-wrap:anywhere
}
.ssh-detail h3{color:#55d6a5;margin-top:0}
.ssh-command{
 padding:9px;margin:7px 0;background:#111f32;
 border-radius:7px;font-family:monospace;font-size:12px;
 overflow-wrap:anywhere
}
.ssh-muted{color:#91a4bd;font-size:13px}
@media(max-width:750px){
 .ssh-grid{grid-template-columns:1fr}
}

.incident-actions button.detail-button{background:#c9a7ff}
#incident-filters{display:flex;gap:16px;flex-wrap:wrap;align-items:center;margin:8px 0 12px}
#incident-filters label{color:#9aacc4;font-size:13px}
#incident-filters select{margin-inline-start:6px;background:#0e192b;color:#e5edf8;border:1px solid #30445f;border-radius:7px;padding:6px 10px}
#incident-filters .filter-count{color:#9aacc4;font-size:13px}
#incident-detail{margin-top:16px}
#incident-detail .detail-box{border:1px solid #30445f;background:#0e192b;border-radius:10px;padding:16px}
#incident-detail .detail-head{display:flex;justify-content:space-between;align-items:center;gap:12px}
#incident-detail .detail-head button{border:0;border-radius:7px;padding:7px 12px;cursor:pointer;background:#253b51;color:#e5edf8}
#incident-detail .detail-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:8px;margin:12px 0}
#incident-detail .detail-grid p{margin:0;color:#9aacc4;font-size:13px}
#incident-detail .detail-scroll{max-height:320px;overflow:auto}
#incident-detail table{min-width:480px}
</style>
</head>
<body>
<header>
<h1>NETLAB SENTINEL</h1>
<p>Security Operations Center | Honeypot Monitoring</p>
</header>
<main>
<div class="status">● Dashboard connected <span id="updated"></span></div>
<section class="cards">
<div class="card"><small>Total Events</small><strong id="total">0</strong></div>
<div class="card"><small>Critical Incidents</small><strong id="critical">0</strong></div>
<div class="card"><small>High Incidents</small><strong id="high">0</strong></div>
<div class="card"><small>Medium Events</small><strong id="medium">0</strong></div>
<div class="card"><small>Open Incidents</small><strong id="open">0</strong></div>
<div class="card"><small>Resolved Incidents</small><strong id="resolved">0</strong></div>
</section>
<section class="panel">
<h2>Security Alerts</h2>
<div id="alertlist">Loading...</div>
</section>
<section class="panel">
<h2>Incident Management</h2>
<div id="incident-filters">
<label>Severity <select id="filter-severity"><option value="ALL">All</option><option value="CRITICAL">CRITICAL</option><option value="HIGH">HIGH</option></select></label>
<label>Status <select id="filter-status"><option value="ALL">All</option><option value="OPEN">OPEN</option><option value="INVESTIGATING">INVESTIGATING</option><option value="RESOLVED">RESOLVED</option></select></label>
<span class="filter-count" id="filter-count"></span>
</div>
<div id="incidents">Loading incidents...</div>
<div id="incident-detail" hidden></div>
</section>

<section class="panel" id="ssh-command-center">
 <div class="event-heading">
  <div>
   <h2>SSH Honeypot Command Center</h2>
   <p class="event-subtitle">
    Cowrie SSH sessions, authentication activity and attacker commands
   </p>
  </div>
  <span class="event-count" id="ssh-status">Loading SSH data...</span>
 </div>

 <div class="ssh-cards">
  <div class="ssh-card">
   <small>Total SSH Sessions</small>
   <strong id="ssh-sessions">0</strong>
  </div>
  <div class="ssh-card">
   <small>Successful Logins</small>
   <strong id="ssh-success">0</strong>
  </div>
  <div class="ssh-card">
   <small>Failed Logins</small>
   <strong id="ssh-failed">0</strong>
  </div>
  <div class="ssh-card">
   <small>Commands Captured</small>
   <strong id="ssh-commands">0</strong>
  </div>
 </div>

 <div class="ssh-grid">
  <div>
   <h3>SSH Sessions</h3>
   <div class="ssh-list" id="ssh-session-list">
    <p class="ssh-muted">Waiting for SSH sessions...</p>
   </div>
  </div>

  <div>
   <h3>Session Investigation</h3>
   <div class="ssh-detail" id="ssh-session-detail">
    <p class="ssh-muted">Select a session to investigate its activity.</p>
   </div>
  </div>
 </div>
</section>

<section class="panel event-explorer">
<div class="event-heading">
 <div>
  <h2>Recent Events</h2>
  <p class="event-subtitle">Live security activity and event investigation</p>
 </div>
 <span id="event-count" class="event-count">0 events</span>
</div>

<div class="event-controls">
 <input id="event-search" type="search"
        placeholder="Search IP, event type, path...">

 <select id="event-type">
  <option value="">All event types</option>
  <option value="login_attempt">Login attempts</option>
  <option value="sensitive_path_probe">Sensitive path probes</option>
  <option value="http_request">HTTP requests</option>
  <option value="service_start">Service start</option>
 </select>

 <select id="event-severity">
  <option value="">All severities</option>
  <option value="CRITICAL">Critical</option>
  <option value="HIGH">High</option>
  <option value="MEDIUM">Medium</option>
  <option value="LOW">Low</option>
  <option value="INFO">Info</option>
 </select>

 <button id="event-reset" type="button">Reset filters</button>
</div>

<div class="event-table-wrap">
 <table>
  <thead>
   <tr>
    <th>Time</th>
    <th>Event</th>
    <th>Source IP</th>
    <th>Path</th>
    <th>Severity</th>
   </tr>
  </thead>
  <tbody id="events"></tbody>
 </table>
</div>

<div class="event-footer">
 <span id="event-page-info">Page 1</span>
 <div>
  <button id="event-prev" type="button" disabled>Previous</button>
  <button id="event-next" type="button" disabled>Next</button>
 </div>
</div>
</section>
</main>
<footer>NetLab Sentinel • Local lab monitoring • Dashboard refreshes every 5 seconds</footer>
<script>
const analysisCache = new Map();
const incidentFilter={severity:'ALL',status:'ALL'};
for(const [id,key] of [['filter-severity','severity'],['filter-status','status']]){
 document.getElementById(id).addEventListener('change',e=>{
  incidentFilter[key]=e.target.value;
  loadIncidents();
 });
}
setupEventExplorer();

const eventExplorer = {
 page: 0,
 pageSize: 20,
 search: "",
 type: "",
 severity: "",
 expanded: null,
 events: []
};

function renderEvents(events){
 const body = document.getElementById('events');
 const search = eventExplorer.search.toLowerCase();

 const filtered = events.filter(e=>{
  const matchesSearch = !search || [
   e.event_type,e.source_ip,e.path,e.timestamp,e.severity
  ].some(v=>String(v||'').toLowerCase().includes(search));

  const matchesType = !eventExplorer.type ||
   e.event_type === eventExplorer.type;

  const matchesSeverity = !eventExplorer.severity ||
   e.severity === eventExplorer.severity;

  return matchesSearch && matchesType && matchesSeverity;
 });

 const totalPages = Math.max(1,Math.ceil(filtered.length/eventExplorer.pageSize));
 eventExplorer.page = Math.min(eventExplorer.page,totalPages-1);

 const start = eventExplorer.page * eventExplorer.pageSize;
 const pageEvents = filtered.slice(start,start+eventExplorer.pageSize);

 document.getElementById('event-count').textContent =
  filtered.length+' matching events';

 document.getElementById('event-page-info').textContent =
  'Page '+(eventExplorer.page+1)+' of '+totalPages;

 document.getElementById('event-prev').disabled = eventExplorer.page===0;
 document.getElementById('event-next').disabled = eventExplorer.page>=totalPages-1;

 body.replaceChildren();

 if(!pageEvents.length){
  const row=document.createElement('tr');
  const cell=document.createElement('td');
  cell.colSpan=5;
  cell.className='event-empty';
  cell.textContent='No events match your filters.';
  row.appendChild(cell);
  body.appendChild(row);
  return;
 }

 pageEvents.forEach((e,index)=>{
  const row=document.createElement('tr');
  row.className='event-row';

  const values=[
   e.timestamp ? new Date(e.timestamp).toLocaleString() : '-',
   e.event_type,
   e.source_ip,
   e.path,
   e.severity
  ];

  values.forEach((value,i)=>{
   const cell=document.createElement('td');

   if(i===4){
    const badge=document.createElement('span');
    badge.className='event-tag '+String(value||'info').toLowerCase();
    badge.textContent=value||'INFO';
    cell.appendChild(badge);
   }else{
    cell.textContent=value||'-';
   }

   row.appendChild(cell);
  });

  row.addEventListener('click',()=>{
   eventExplorer.expanded =
    eventExplorer.expanded===e._eventKey ? null : e._eventKey;
   renderEvents(events);
  });

  body.appendChild(row);

  if(eventExplorer.expanded===e._eventKey){
   const detailRow=document.createElement('tr');
   detailRow.className='event-detail-row';

   const detailCell=document.createElement('td');
   detailCell.colSpan=5;

   const heading=document.createElement('strong');
   heading.textContent='Event Details';
   detailCell.appendChild(heading);

   const details=document.createElement('pre');
   details.style.whiteSpace='pre-wrap';
   details.style.overflowWrap='anywhere';
   details.style.margin='10px 0 0';
   details.textContent=JSON.stringify(e,null,2);

   detailCell.appendChild(details);
   detailRow.appendChild(detailCell);
   body.appendChild(detailRow);
  }
 });
}

function setupEventExplorer(){
 const search=document.getElementById('event-search');
 const type=document.getElementById('event-type');
 const severity=document.getElementById('event-severity');

 search.addEventListener('input',()=>{
  eventExplorer.search=search.value.trim();
  eventExplorer.page=0;
  eventExplorer.expanded=null;
  renderEvents(eventExplorer.events);
 });

 type.addEventListener('change',()=>{
  eventExplorer.type=type.value;
  eventExplorer.page=0;
  eventExplorer.expanded=null;
  renderEvents(eventExplorer.events);
 });

 severity.addEventListener('change',()=>{
  eventExplorer.severity=severity.value;
  eventExplorer.page=0;
  eventExplorer.expanded=null;
  renderEvents(eventExplorer.events);
 });

 document.getElementById('event-reset').addEventListener('click',()=>{
  search.value='';
  type.value='';
  severity.value='';
  eventExplorer.search='';
  eventExplorer.type='';
  eventExplorer.severity='';
  eventExplorer.page=0;
  eventExplorer.expanded=null;
  renderEvents(eventExplorer.events);
 });

 document.getElementById('event-prev').addEventListener('click',()=>{
  if(eventExplorer.page>0){
   eventExplorer.page--;
   eventExplorer.expanded=null;
   renderEvents(eventExplorer.events);
  }
 });

 document.getElementById('event-next').addEventListener('click',()=>{
  const totalPages=Math.ceil(
   eventExplorer.events.filter(e=>{
    const q=eventExplorer.search.toLowerCase();
    return (!q || [e.event_type,e.source_ip,e.path,e.timestamp,e.severity]
     .some(v=>String(v||'').toLowerCase().includes(q))) &&
     (!eventExplorer.type || e.event_type===eventExplorer.type) &&
     (!eventExplorer.severity || e.severity===eventExplorer.severity);
   }).length/eventExplorer.pageSize
  );

  if(eventExplorer.page<totalPages-1){
   eventExplorer.page++;
   eventExplorer.expanded=null;
   renderEvents(eventExplorer.events);
  }
 });
}



async function updateIncident(id,status){
 try{
  const response=await fetch('/api/incidents/update',{
   method:'POST',
   headers:{'Content-Type':'application/json'},
   body:JSON.stringify({id,status})
  });
  const result=await response.json();
  if(!response.ok)throw new Error(result.error||'Update failed');
  await refresh();
 }catch(error){
  alert('Incident update failed: '+error.message);
 }
}


function renderAIResult(target,a){
 target.replaceChildren();

 function addSection(title,content){
  const section=document.createElement('div');
  section.style.marginBottom='12px';

  const heading=document.createElement('strong');
  heading.textContent=title;
  section.appendChild(heading);

  const body=document.createElement('div');
  body.style.marginTop='5px';
  body.style.lineHeight='1.7';
  body.textContent=content;
  section.appendChild(body);

  target.appendChild(section);
 }

 addSection('Attack Classification',a.attack_type||'Unknown');
 addSection('Risk Level',(a.risk_level||'UNKNOWN')+
  ' | Original severity: '+(a.original_severity||'UNKNOWN'));
 addSection('Explanation',a.explanation||'No explanation available');

 if(a.evidence){
  addSection('Evidence',
   'Login attempts: '+(a.evidence.login_attempts??0)+
   ' | Sensitive probes: '+(a.evidence.sensitive_probes??0)+
   ' | Requests: '+(a.evidence.request_count??0));
 }

 if(Array.isArray(a.findings)&&a.findings.length){
  addSection('Findings','• '+a.findings.join('\n• '));
 }

 if(Array.isArray(a.recommendations)&&a.recommendations.length){
  addSection('Recommendations','• '+a.recommendations.join('\n• '));
 }

 addSection('Analysis Limitations',a.limitations||'Not specified');
}

async function showIncidentDetail(id){
 const target=document.getElementById('incident-detail');
 target.hidden=false;
 target.textContent='Loading incident details...';
 try{
  const response=await fetch('/api/incident?id='+encodeURIComponent(id),{cache:'no-store'});
  if(!response.ok)throw new Error('Incident not found');
  const d=await response.json();
  const inc=d.incident||{};
  const ev=inc.evidence||{};

  const box=document.createElement('div');
  box.className='detail-box';

  const head=document.createElement('div');
  head.className='detail-head';
  const h=document.createElement('h2');
  h.textContent='Incident '+inc.id+' — '+inc.title;
  const close=document.createElement('button');
  close.type='button';
  close.textContent='Close';
  close.addEventListener('click',()=>{target.hidden=true;target.replaceChildren();});
  head.append(h,close);
  box.appendChild(head);

  const grid=document.createElement('div');
  grid.className='detail-grid';
  const facts=[
   'Source IP: '+inc.source_ip,
   'Rule: '+inc.rule,
   'Severity: '+inc.severity,
   'Status: '+inc.status,
   'Login attempts: '+ev.login_attempts,
   'Sensitive probes: '+ev.sensitive_probes,
   'Window: '+ev.window_minutes+' min',
   'Created: '+inc.created_at,
   'First activity: '+(d.first_seen||'-'),
   'Last activity: '+(d.last_seen||'-'),
   'Related events: '+d.related_events_total
  ];
  for(const f of facts){
   const p=document.createElement('p');
   p.textContent=f;
   grid.appendChild(p);
  }
  box.appendChild(grid);

  const counts=document.createElement('p');
  counts.textContent='Event types: '+Object.entries(d.event_type_counts||{})
   .map(([k,v])=>k+' ×'+v).join(', ');
  box.appendChild(counts);

  const wrap=document.createElement('div');
  wrap.className='detail-scroll';
  const table=document.createElement('table');
  const thead=document.createElement('thead');
  const hr=document.createElement('tr');
  for(const c of ['Time','Event','Method','Path','Source']){
   const th=document.createElement('th');
   th.textContent=c;
   hr.appendChild(th);
  }
  thead.appendChild(hr);
  table.appendChild(thead);
  const tbody=document.createElement('tbody');
  for(const e of (d.timeline||[])){
   const tr=document.createElement('tr');
   for(const v of [e.timestamp,e.event_type,e.method,e.path,e.source]){
    const td=document.createElement('td');
    td.textContent=v||'-';
    tr.appendChild(td);
   }
   tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  wrap.appendChild(table);
  box.appendChild(wrap);

  target.replaceChildren(box);
  target.scrollIntoView({behavior:'smooth',block:'nearest'});
 }catch(error){
  target.textContent='Incident details unavailable: '+error.message;
 }
}

async function loadIncidents(){
 const container=document.getElementById('incidents');
 const response=await fetch('/api/incidents',{cache:'no-store'});
 if(!response.ok)throw new Error('Incident API unavailable');
 const allIncidents=await response.json();
 const incidents=allIncidents.filter(i=>
  (incidentFilter.severity==='ALL'||i.severity===incidentFilter.severity)&&
  (incidentFilter.status==='ALL'||i.status===incidentFilter.status));
 document.getElementById('filter-count').textContent=
  'Showing '+incidents.length+' of '+allIncidents.length;
 container.replaceChildren();

 if(!incidents.length){
  container.textContent=allIncidents.length
   ?'No incidents match the selected filters.':'No incidents recorded.';
  return;
 }

 for(const incident of incidents){
  const box=document.createElement('div');
  box.className='incident';

  const top=document.createElement('div');
  top.className='incident-top';

  const severity=document.createElement('strong');
  severity.textContent=incident.severity;
  severity.className=incident.severity==='CRITICAL'
   ?'severity-critical':'severity-high';

  const status=document.createElement('span');
  status.className='incident-status';
  status.textContent=incident.status;

  top.append(severity,status);
  box.appendChild(top);

  const title=document.createElement('h3');
  title.textContent=incident.title;
  box.appendChild(title);

  const details=[
   'ID: '+incident.id,
   'Source IP: '+incident.source_ip,
   'Rule: '+incident.rule,
   'Login attempts: '+incident.evidence.login_attempts,
   'Sensitive probes: '+incident.evidence.sensitive_probes,
   'Detection window: '+incident.evidence.window_minutes+' minutes'
  ];

  for(const detail of details){
   const line=document.createElement('p');
   line.textContent=detail;
   box.appendChild(line);
  }

  const actions=document.createElement('div');
  actions.className='incident-actions';

  if(incident.status!=='RESOLVED'){
   const investigate=document.createElement('button');
   investigate.type='button';
   investigate.textContent='Investigate';
   investigate.disabled=incident.status==='INVESTIGATING';
   investigate.addEventListener('click',()=>{
    updateIncident(incident.id,'INVESTIGATING');
   });

   const resolve=document.createElement('button');
   resolve.type='button';
   resolve.className='resolve';
   resolve.textContent='Resolve';
   resolve.addEventListener('click',()=>{
    updateIncident(incident.id,'RESOLVED');
   });

   actions.append(investigate,resolve);
  }

  const aiButton=document.createElement('button');
  aiButton.type='button';
  aiButton.className='ai-button';
  aiButton.textContent='AI Analyze';

  const aiResult=document.createElement('div');
  aiResult.className='ai-result';
  aiResult.hidden=true;

  if(analysisCache.has(incident.id)){
   aiResult.hidden=false;
   renderAIResult(aiResult,analysisCache.get(incident.id));
  }

  aiButton.addEventListener('click',async()=>{
   aiButton.disabled=true;
   aiButton.textContent='Analyzing...';
   aiResult.hidden=false;
   aiResult.textContent='AI is analyzing this incident. Please wait...';

   try{
    const response=await fetch('/api/ai/analyze',{
     method:'POST',
     headers:{'Content-Type':'application/json'},
     body:JSON.stringify({id:incident.id})
    });
    const result=await response.json();
    if(!response.ok)throw new Error(result.error||'AI analysis unavailable');

    const a=result.analysis;
    if(!a || typeof a !== 'object') {
     throw new Error('Invalid analysis response');
    }

    analysisCache.set(incident.id,a);
    renderAIResult(aiResult,a);

   }catch(error){
    aiResult.textContent='AI analysis unavailable: '+error.message;
   }finally{
    aiButton.disabled=false;
    aiButton.textContent='AI Analyze';
   }
  });

  const detailButton=document.createElement('button');
  detailButton.type='button';
  detailButton.className='detail-button';
  detailButton.textContent='Details';
  detailButton.addEventListener('click',()=>showIncidentDetail(incident.id));
  actions.appendChild(detailButton);
  actions.appendChild(aiButton);
  box.appendChild(actions);
  box.appendChild(aiResult);
  container.appendChild(box);
 }
}


let selectedSSHSession = null;

function renderSSH(data){
 const sessions = Array.isArray(data.sessions) ? data.sessions : [];

 document.getElementById('ssh-sessions').textContent =
  data.total_sessions ?? sessions.length;

 document.getElementById('ssh-success').textContent =
  data.login_successes ?? 0;

 document.getElementById('ssh-failed').textContent =
  data.login_failures ?? 0;

 document.getElementById('ssh-commands').textContent =
  data.total_commands ?? 0;

 document.getElementById('ssh-status').textContent =
  'Live data • ' + new Date().toLocaleTimeString();

 const list = document.getElementById('ssh-session-list');
 list.replaceChildren();

 if(!sessions.length){
  const empty = document.createElement('p');
  empty.className = 'ssh-muted';
  empty.textContent = 'No SSH sessions recorded yet.';
  list.appendChild(empty);
  selectedSSHSession = null;
  renderSSHDetail(null);
  return;
 }

 if(!sessions.some(s => s.session_id === selectedSSHSession)){
  selectedSSHSession = sessions[0].session_id;
 }

 sessions.forEach(session => {
  const box = document.createElement('div');
  box.className = 'ssh-session' +
   (session.session_id === selectedSSHSession ? ' selected' : '');

  const title = document.createElement('strong');
  title.textContent = session.source_ip || 'Unknown source';

  const badge = document.createElement('span');
  badge.className = 'ssh-badge ' +
   String(session.severity || 'INFO').toLowerCase();
  badge.textContent = session.severity || 'INFO';

  const info = document.createElement('p');
  info.textContent =
   'Commands: ' + (session.command_count ?? 0) +
   ' | Failed logins: ' + (session.login_failed ?? 0);

  const time = document.createElement('p');
  time.textContent = 'Last seen: ' +
   (session.last_seen ? new Date(session.last_seen).toLocaleString() : '-');

  box.append(title, document.createTextNode(' '), badge, info, time);

  box.addEventListener('click', () => {
   selectedSSHSession = session.session_id;
   renderSSH(data);
  });

  list.appendChild(box);
 });

 renderSSHDetail(
  sessions.find(s => s.session_id === selectedSSHSession)
 );
}

function renderSSHDetail(session){
 const target = document.getElementById('ssh-session-detail');
 target.replaceChildren();

 if(!session){
  const empty = document.createElement('p');
  empty.className = 'ssh-muted';
  empty.textContent = 'No session selected.';
  target.appendChild(empty);
  return;
 }

 function addLine(label, value){
  const p = document.createElement('p');
  const strong = document.createElement('strong');
  strong.textContent = label + ': ';
  p.append(strong, document.createTextNode(String(value === null || value === undefined || value === '' ? '-' : value)));
  target.appendChild(p);
 }

 const heading = document.createElement('h3');
 heading.textContent = 'Session ' + session.session_id;
 target.appendChild(heading);

 addLine('Source IP', session.source_ip);
 addLine('Destination IP', session.destination_ip);
 addLine('Username', session.username);
 addLine('First seen', session.first_seen);
 addLine('Last seen', session.last_seen);
 addLine('Successful logins', session.login_success);
 addLine('Failed logins', session.login_failed);
 addLine('Total events', session.event_count);

 const phaseHeading = document.createElement('h4');
 phaseHeading.textContent = 'Attack Phase Analysis';
 target.appendChild(phaseHeading);

 if(session.attack_phases && session.attack_phases.length){
  session.attack_phases.forEach(item => {
   const box = document.createElement('div');
   box.className = 'reason';

   const title = document.createElement('strong');
   title.textContent = item.phase;

   const confidence = document.createElement('p');
   confidence.className = 'ssh-muted';
   confidence.textContent = item.confidence;

   box.append(title, confidence);

   (item.evidence || []).forEach(command => {
    const evidence = document.createElement('div');
    evidence.className = 'ssh-command';
    evidence.textContent = command;
    box.appendChild(evidence);
   });

   target.appendChild(box);
  });
 }else{
  const emptyPhase = document.createElement('p');
  emptyPhase.className = 'ssh-muted';
  emptyPhase.textContent = 'No attack phase indicators identified.';
  target.appendChild(emptyPhase);
 }

 const reasons = document.createElement('h4');
 reasons.textContent = 'Behavior Analysis';
 target.appendChild(reasons);

 if(session.reasons && session.reasons.length){
  session.reasons.forEach(reason => {
   const p = document.createElement('p');
   p.className = 'ssh-muted';
   p.textContent = '• ' + reason;
   target.appendChild(p);
  });
 }else{
  addLine('Analysis', 'No suspicious behavior detected by current rules.');
 }

 const commandsHeading = document.createElement('h4');
 commandsHeading.textContent = 'Captured Commands';
 target.appendChild(commandsHeading);

 if(session.commands && session.commands.length){
  session.commands.forEach(item => {
   const command = document.createElement('div');
   command.className = 'ssh-command';
   command.textContent =
    (item.timestamp ? new Date(item.timestamp).toLocaleTimeString() + ' — ' : '') +
    item.command;
   target.appendChild(command);
  });
 }else{
  const p = document.createElement('p');
  p.className = 'ssh-muted';
  p.textContent = 'No commands captured in this session.';
  target.appendChild(p);
 }
}

async function loadSSH(){
 try{
  const response = await fetch('/api/ssh', {cache:'no-store'});
  if(!response.ok) throw new Error('SSH API unavailable');
  const data = await response.json();
  renderSSH(data);
 }catch(error){
  document.getElementById('ssh-status').textContent = 'SSH API error';
 }
}

async function refresh(){
 try{
  const response=await fetch('/api/summary',{cache:'no-store'});
  if(!response.ok)throw new Error('API unavailable');
  const d=await response.json();
  await loadSSH();
  await loadIncidents();
  document.getElementById('total').textContent=d.total;
  document.getElementById('updated').textContent=' • Updated '+new Date().toLocaleTimeString();

  const validEvents=(d.recent||[])
   .filter(e=>e && e.timestamp && e.event_type &&
    String(e.timestamp).trim() && String(e.event_type).trim())
   .map((e,index)=>({...e,_eventKey:String(e.timestamp)+'|'+String(e.event_type)+'|'+index}));

  eventExplorer.events=validEvents;
  renderEvents(validEvents);

  document.getElementById('critical').textContent=d.critical_incidents??0;
  document.getElementById('high').textContent=d.high_incidents??0;
  document.getElementById('medium').textContent=d.medium_events??0;
  document.getElementById('open').textContent=d.open_incidents??0;
  document.getElementById('resolved').textContent=d.resolved_incidents??0;

  const alerts=document.getElementById('alertlist');
  alerts.replaceChildren();

  const activeIncidents=(d.incidents||[])
   .filter(x=>x.status!=='RESOLVED')
   .sort((a,b)=>{
    const rank={CRITICAL:0,HIGH:1,MEDIUM:2,LOW:3};
    return (rank[a.severity]??4)-(rank[b.severity]??4);
   });

  if(!activeIncidents.length){
   alerts.textContent='No open security incidents. Monitoring is active.';
  }else{
   for(const incident of activeIncidents){
    const card=document.createElement('div');
    card.className='alert '+String(incident.severity||'').toLowerCase();

    const title=document.createElement('h3');
    title.textContent=(incident.severity||'ALERT')+' — '+(incident.title||'Security incident');

    const source=document.createElement('p');
    source.textContent='Source: '+(incident.source_ip||'Unknown');

    const status=document.createElement('p');
    status.textContent='Status: '+(incident.status||'OPEN')+' | ID: '+(incident.id||'-');

    card.append(title,source,status);
    alerts.appendChild(card);
   }
  }

 }catch(e){
  document.getElementById('updated').textContent=' • Connection error';
 }
}
refresh();
setInterval(refresh,5000);
</script>
</body>
</html>"""


def load_events():
    events = []
    try:
        with EVENTS_FILE.open(encoding="utf-8") as f:
            for line in f:
                try:
                    item = json.loads(line)
                    if isinstance(item, dict):
                        events.append(item)
                except json.JSONDecodeError:
                    continue
    except FileNotFoundError:
        pass
    return events[-1000:]


def normalize(item):
    payload = item.get("payload")
    if isinstance(payload, dict):
        return {
            "timestamp": str(
                (item.get("ts") if payload.get("sensor") == "cowrie" else None)
                or payload.get("timestamp") or item.get("ts") or ""
            ),
            "event_type": str(payload.get("event_type") or item.get("event") or "unknown"),
            "source_ip": str(payload.get("source_ip") or ""),
            "path": str(payload.get("path") or ""),
        }
    return {
        "timestamp": str(item.get("timestamp") or item.get("ts") or ""),
        "event_type": str(item.get("event_type") or item.get("event") or "unknown"),
        "source_ip": str(item.get("source_ip") or ""),
        "path": str(item.get("path") or ""),
    }


def parse_timestamp(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None



def load_incidents():
    try:
        with INCIDENTS_FILE.open(encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return []


def save_incidents(incidents):
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    temporary = INCIDENTS_FILE.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8") as f:
        json.dump(incidents, f, ensure_ascii=False, indent=2)
        f.write("\n")
    temporary.replace(INCIDENTS_FILE)


def sync_incidents(alerts, login_sources, probe_sources, window_minutes, ssh_fail_sources=None):
    ssh_fail_sources = ssh_fail_sources or {}
    now = datetime.now(timezone.utc)
    incidents = load_incidents()

    # Index existing incidents by source and detection rule.
    # This also recognizes older incidents created with time buckets.
    existing = {}
    for item in incidents:
        key = (item.get("source_ip"), item.get("rule"))
        if all(key):
            previous = existing.get(key)
            if previous is None or str(item.get("updated_at", "")) > str(previous.get("updated_at", "")):
                existing[key] = item

    for ip in sorted(set(login_sources) | set(probe_sources)):
        login_count = login_sources[ip]
        probe_count = probe_sources[ip]

        if login_count >= 5 and probe_count >= 3:
            rule = "COMBINED_BRUTE_FORCE_AND_PROBING"
            severity = "CRITICAL"
            title = "Combined brute-force and sensitive-path probing"
        elif login_count >= 5:
            rule = "HTTP_BRUTE_FORCE"
            severity = "HIGH"
            title = "Possible HTTP brute-force activity"
        elif probe_count >= 3:
            rule = "SENSITIVE_PATH_PROBING"
            severity = "HIGH"
            title = "Sensitive-path probing"
        else:
            continue

        key = (ip, rule)
        evidence = {
            "login_attempts": login_count,
            "sensitive_probes": probe_count,
            "window_minutes": window_minutes
        }

        incident = existing.get(key)

        if incident:
            # Update the existing incident instead of creating duplicates.
            incident["updated_at"] = now.isoformat()
            incident["severity"] = severity
            incident["title"] = title
            incident["evidence"] = evidence

            # New activity after resolution reopens the same incident.
            if incident.get("status") == "RESOLVED":
                incident["status"] = "OPEN"
                incident["reopened_at"] = now.isoformat()
                incident["reopen_count"] = int(
                    incident.get("reopen_count", 0)
                ) + 1
        else:
            fingerprint = f"{ip}|{rule}"
            incident_id = hashlib.sha256(
                fingerprint.encode("utf-8")
            ).hexdigest()[:12].upper()

            incident = {
                "id": incident_id,
                "fingerprint": fingerprint,
                "created_at": now.isoformat(),
                "updated_at": now.isoformat(),
                "source_ip": ip,
                "rule": rule,
                "title": title,
                "severity": severity,
                "status": "OPEN",
                "evidence": evidence,
                "reopen_count": 0
            }

            incidents.append(incident)
            existing[key] = incident

    for ip in sorted(ssh_fail_sources):
        fail_count = ssh_fail_sources[ip]
        if fail_count < 5:
            continue
        rule = "SSH_BRUTE_FORCE"
        key = (ip, rule)
        evidence = {
            "login_attempts": fail_count,
            "sensitive_probes": 0,
            "window_minutes": window_minutes
        }
        incident = existing.get(key)
        if incident:
            incident["updated_at"] = now.isoformat()
            incident["evidence"] = evidence
            if incident.get("status") == "RESOLVED":
                incident["status"] = "OPEN"
                incident["reopened_at"] = now.isoformat()
                incident["reopen_count"] = int(incident.get("reopen_count", 0)) + 1
        else:
            fingerprint = f"{ip}|{rule}"
            incident = {
                "id": hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()[:12].upper(),
                "fingerprint": fingerprint,
                "created_at": now.isoformat(),
                "updated_at": now.isoformat(),
                "source_ip": ip,
                "rule": rule,
                "title": "Possible SSH brute-force activity",
                "severity": "HIGH",
                "status": "OPEN",
                "evidence": evidence,
                "reopen_count": 0
            }
            incidents.append(incident)
            existing[key] = incident

    save_incidents(incidents)
    return incidents


def update_incident(incident_id, new_status):
    allowed = {"OPEN", "INVESTIGATING", "RESOLVED"}
    if new_status not in allowed:
        return None, "invalid_status"

    with INCIDENT_LOCK:
        incidents = load_incidents()
        for incident in incidents:
            if incident.get("id") == incident_id:
                incident["status"] = new_status
                incident["updated_at"] = datetime.now(timezone.utc).isoformat()
                save_incidents(incidents)
                return incident, None

    return None, "not_found"




def build_incident_detail(incident_id):
    with INCIDENT_LOCK:
        incidents = load_incidents()
    incident = next((i for i in incidents if i.get("id") == incident_id), None)
    if incident is None:
        return None

    source_ip = incident.get("source_ip", "")
    timeline = []
    counts = {}

    start = parse_timestamp(incident.get("created_at"))
    end = parse_timestamp(incident.get("updated_at"))
    if start and end:
        start = start - timedelta(minutes=5)
        end = end + timedelta(minutes=1)

    for raw in load_events():
        item = normalize(raw)
        if item["source_ip"] != source_ip:
            continue
        if start and end:
            ts = parse_timestamp(item["timestamp"])
            if ts is None:
                continue
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            if not (start <= ts <= end):
                continue
        payload = raw.get("payload") if isinstance(raw.get("payload"), dict) else {}
        counts[item["event_type"]] = counts.get(item["event_type"], 0) + 1
        timeline.append({
            "timestamp": item["timestamp"],
            "event_type": item["event_type"],
            "path": item["path"],
            "method": str(payload.get("method") or ""),
            "source": str(raw.get("source") or ""),
        })

    timeline.sort(key=lambda e: e["timestamp"])
    first_seen = timeline[0]["timestamp"] if timeline else None
    last_seen = timeline[-1]["timestamp"] if timeline else None

    return {
        "incident": incident,
        "related_events_total": len(timeline),
        "event_type_counts": counts,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "timeline": timeline[-50:],
    }


def classify_attack_phases(commands):
    """Classify observed Cowrie commands as behavioral indicators."""
    rules = [
        ("Reconnaissance", [
            "whoami", "id", "uname", "hostname", "pwd",
            "ifconfig", "ip addr", "ip route", "netstat",
            "ps", "ls", "cat /etc/passwd", "cat /etc/os-release"
        ]),
        ("Execution", [
            "python", "python3", "bash", "sh ", "perl",
            "php", "ruby", "nc ", "netcat"
        ]),
        ("Persistence", [
            "useradd", "crontab", "systemctl enable",
            "authorized_keys", "ssh-keygen", "chattr"
        ]),
        ("Privilege Escalation", [
            "sudo", "su ", "chmod", "chown", "passwd"
        ]),
        ("Defense Evasion", [
            "iptables", "history -c", "unset history",
            "rm /var/log", "kill "
        ]),
        ("Exfiltration Indicators", [
            "scp ", "sftp ", "curl -t", "curl --upload-file",
            "wget --post-file"
        ]),
    ]

    found = {}
    for item in commands:
        command = str(item.get("command", "")).strip()
        lower = command.lower()

        if not lower:
            continue

        for phase, indicators in rules:
            if any(token in lower for token in indicators):
                found.setdefault(phase, [])
                if command not in found[phase]:
                    found[phase].append(command[:200])

    result = []
    for phase, evidence in found.items():
        result.append({
            "phase": phase,
            "confidence": "Behavioral indicator",
            "evidence": evidence[:10]
        })

    return result


def cowrie_time(item, payload):
    # Cowrie writes local EST time labelled as Z; the Core receive time is reliable.
    return str(item.get("ts") or payload.get("timestamp") or "")


def build_ssh_summary():
    raw_events = load_events()
    sessions = {}

    suspicious_commands = {
        "wget", "curl", "nc", "netcat", "nmap",
        "chmod", "useradd", "passwd", "iptables",
        "systemctl", "crontab", "ssh-keygen"
    }

    for item in raw_events:
        payload = item.get("payload")
        if not isinstance(payload, dict):
            continue

        if payload.get("sensor") != "cowrie":
            continue

        event_type = str(payload.get("event_type", ""))
        session_id = str(payload.get("session", ""))

        if not event_type.startswith("cowrie.") or not session_id:
            continue

        session = sessions.setdefault(session_id, {
            "session_id": session_id,
            "source_ip": str(payload.get("source_ip", "")),
            "destination_ip": str(payload.get("destination_ip", "")),
            "username": str(payload.get("username", "")),
            "first_seen": cowrie_time(item, payload),
            "last_seen": cowrie_time(item, payload),
            "events": [],
            "commands": [],
            "login_success": 0,
            "login_failed": 0,
            "reasons": [],
            "severity": "INFO"
        })

        timestamp = cowrie_time(item, payload)
        session["last_seen"] = timestamp or session["last_seen"]

        username = payload.get("username")
        if username:
            session["username"] = str(username)

        if event_type == "cowrie.login.success":
            session["login_success"] += 1

        elif event_type == "cowrie.login.failed":
            session["login_failed"] += 1

        elif event_type == "cowrie.command.input":
            command = str(payload.get("command") or "")
            if command:
                session["commands"].append({
                    "timestamp": timestamp,
                    "command": command[:500]
                })

                first_word = command.strip().split()[0].lower().split("/")[-1] if command.strip() else ""

                if first_word in suspicious_commands:
                    reason = "Potentially sensitive command: " + first_word
                    if reason not in session["reasons"]:
                        session["reasons"].append(reason)

        session["events"].append({
            "event_type": event_type,
            "timestamp": timestamp
        })

    result = []

    for session in sessions.values():
        if session["login_failed"] >= 5:
            session["reasons"].append("Multiple failed SSH login attempts")

        if session["login_success"]:
            session["reasons"].append("SSH authentication succeeded inside honeypot")

        if session["commands"]:
            session["reasons"].append("Interactive commands executed")

        if any("Potentially sensitive command" in x for x in session["reasons"]):
            session["severity"] = "HIGH"
        elif session["login_failed"] >= 5:
            session["severity"] = "HIGH"
        elif session["login_success"] or session["commands"]:
            session["severity"] = "MEDIUM"

        session["attack_phases"] = classify_attack_phases(session["commands"])

        session["event_count"] = len(session["events"])
        session["command_count"] = len(session["commands"])
        session["events"] = session["events"][-100:]
        session["commands"] = session["commands"][-100:]

        result.append(session)

    result.sort(
        key=lambda x: x.get("last_seen", ""),
        reverse=True
    )

    return {
        "total_sessions": len(result),
        "login_successes": sum(x["login_success"] for x in result),
        "login_failures": sum(x["login_failed"] for x in result),
        "total_commands": sum(x["command_count"] for x in result),
        "sessions": result[:100]
    }


def build_summary():
    records = [normalize(x) for x in load_events()]
    now = datetime.now(timezone.utc)
    window_minutes = 5

    logins = [x for x in records if x["event_type"] == "login_attempt"]
    probes = [x for x in records if x["event_type"] == "sensitive_path_probe"]
    sources = {x["source_ip"] for x in records if x["source_ip"]}

    recent_window = []
    for event in records:
        ts = parse_timestamp(event["timestamp"])
        if ts is None:
            continue
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        age = (now - ts).total_seconds()
        if 0 <= age <= window_minutes * 60:
            recent_window.append(event)

    login_sources = Counter(
        x["source_ip"] for x in recent_window
        if x["event_type"] == "login_attempt" and x["source_ip"]
    )
    probe_sources = Counter(
        x["source_ip"] for x in recent_window
        if x["event_type"] == "sensitive_path_probe" and x["source_ip"]
    )

    ssh_fail_sources = Counter(
        x["source_ip"] for x in recent_window
        if x["event_type"] == "cowrie.login.failed" and x["source_ip"]
    )

    alerts = []
    for ip in sorted(set(login_sources) | set(probe_sources)):
        login_count = login_sources[ip]
        probe_count = probe_sources[ip]

        if login_count >= 5 and probe_count >= 3:
            alerts.append(
                f"CRITICAL: Combined brute-force and path probing from {ip} "
                f"({login_count} login attempts, {probe_count} probes in {window_minutes}m)"
            )
        else:
            if login_count >= 5:
                alerts.append(
                    f"HIGH: Possible brute-force activity from {ip} "
                    f"({login_count} attempts in {window_minutes}m)"
                )
            if probe_count >= 3:
                alerts.append(
                    f"HIGH: Sensitive-path probing from {ip} "
                    f"({probe_count} probes in {window_minutes}m)"
                )

    for ip, count in sorted(ssh_fail_sources.items()):
        if count >= 5:
            alerts.append(
                f"HIGH: Possible SSH brute-force from {ip} "
                f"({count} failed logins in {window_minutes}m)"
            )

    with INCIDENT_LOCK:
        incidents = sync_incidents(alerts, login_sources, probe_sources, window_minutes, ssh_fail_sources)

    recent = list(reversed(records[-50:]))
    for event in recent:
        event["severity"] = (
            "HIGH" if event["event_type"] == "sensitive_path_probe"
            else "MEDIUM" if event["event_type"] == "login_attempt"
            else "INFO"
        )

    return {
        "total": len(records),
        "login_attempts": len(logins),
        "sensitive_probes": len(probes),
        "unique_sources": len(sources),
        "alerts": alerts,
        "incidents": incidents,
        "critical_incidents": sum(1 for x in incidents if x.get("severity") == "CRITICAL" and x.get("status") != "RESOLVED"),
        "high_incidents": sum(1 for x in incidents if x.get("severity") == "HIGH" and x.get("status") != "RESOLVED"),
        "medium_events": sum(1 for x in recent if x.get("severity") == "MEDIUM"),
        "open_incidents": sum(1 for x in incidents if x.get("status") != "RESOLVED"),
        "resolved_incidents": sum(1 for x in incidents if x.get("status") == "RESOLVED"),
        "detection_window_minutes": window_minutes,
        "window_login_attempts": sum(login_sources.values()),
        "window_sensitive_probes": sum(probe_sources.values()),
        "recent": recent,
    }



class Handler(BaseHTTPRequestHandler):
    def send_body(self, status, body, content_type):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            self.send_body(200, HTML, "text/html; charset=utf-8")
        elif path == "/api/ssh":
            body = json.dumps(build_ssh_summary(), ensure_ascii=False)
            self.send_body(200, body, "application/json; charset=utf-8")
        elif path == "/api/summary":
            body = json.dumps(build_summary(), ensure_ascii=False)
            self.send_body(200, body, "application/json; charset=utf-8")
        elif path == "/api/incidents":
            with INCIDENT_LOCK:
                body = json.dumps(load_incidents(), ensure_ascii=False)
            self.send_body(200, body, "application/json; charset=utf-8")
        elif path == "/api/incident":
            query = parse_qs(urlsplit(self.path).query)
            incident_id = (query.get("id") or [""])[0]
            detail = build_incident_detail(incident_id) if incident_id else None
            if detail is None:
                self.send_body(404, '{"error":"incident not found"}', "application/json")
            else:
                body = json.dumps(detail, ensure_ascii=False)
                self.send_body(200, body, "application/json; charset=utf-8")
        elif path == "/healthz":
            self.send_body(200, '{"status":"ok"}', "application/json")
        else:
            self.send_body(404, '{"error":"not found"}', "application/json")


    def do_POST(self):
        path = urlsplit(self.path).path

        if path == "/api/ai/analyze":
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 4096:
                    raise ValueError("invalid body size")

                payload = json.loads(self.rfile.read(length))
                incident_id = str(payload.get("id", ""))

                if not incident_id:
                    raise ValueError("missing incident id")

                with INCIDENT_LOCK:
                    incidents = load_incidents()
                    incident = next(
                        (x for x in incidents if x.get("id") == incident_id),
                        None
                    )

                if incident is None:
                    self.send_body(
                        404,
                        json.dumps({"error": "incident not found"}),
                        "application/json"
                    )
                    return

                evidence = incident.get("evidence", {})

                # لا نرسل IP أو بيانات اعتماد أو مسارات خام إلى الموديل.
                safe_data = {
                    "event_type": incident.get("rule", "security_incident"),
                    "severity": incident.get("severity", "UNKNOWN"),
                    "login_attempts": evidence.get("login_attempts", 0),
                    "sensitive_probes": evidence.get("sensitive_probes", 0),
                    "request_count": (
                        evidence.get("login_attempts", 0)
                        + evidence.get("sensitive_probes", 0)
                    ),
                    "unique_paths": 0,
                    "unique_methods": 0
                }

                request_data = json.dumps(safe_data).encode("utf-8")
                req = urllib.request.Request(
                    AI_ANALYZER_URL + "/analyze",
                    data=request_data,
                    headers={"Content-Type": "application/json"},
                    method="POST"
                )

                with urllib.request.urlopen(req, timeout=245) as response:
                    result = json.loads(response.read())

                if result.get("status") != "success":
                    raise RuntimeError("AI analysis unavailable")

                self.send_body(
                    200,
                    json.dumps({
                        "status": "success",
                        "analysis": result.get("analysis", "")
                    }, ensure_ascii=False),
                    "application/json; charset=utf-8"
                )
                return

            except Exception as exc:
                self.send_body(
                    503,
                    json.dumps({
                        "status": "unavailable",
                        "error": str(exc)[:200]
                    }, ensure_ascii=False),
                    "application/json; charset=utf-8"
                )
                return

        if path != "/api/incidents/update":
            self.send_body(404, '{"error":"not found"}', "application/json")
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 4096:
                raise ValueError("invalid body size")
            payload = json.loads(self.rfile.read(length))
            incident_id = str(payload.get("id", ""))
            status = str(payload.get("status", "")).upper()
            if not incident_id:
                raise ValueError("missing incident id")
        except (ValueError, TypeError, json.JSONDecodeError):
            self.send_body(400, '{"error":"invalid request"}', "application/json")
            return

        incident, error = update_incident(incident_id, status)

        if error == "invalid_status":
            self.send_body(400, '{"error":"invalid status"}', "application/json")
        elif error == "not_found":
            self.send_body(404, '{"error":"incident not found"}', "application/json")
        else:
            body = json.dumps(incident, ensure_ascii=False)
            self.send_body(200, body, "application/json; charset=utf-8")

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    print(f"Dashboard listening on {HOST}:{PORT}")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
