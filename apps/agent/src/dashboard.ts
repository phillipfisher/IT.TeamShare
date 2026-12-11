/**
 * Interim local dashboard (the desktop tray app is pending Phase 8 packaging). Static page with no
 * embedded data: it asks for the bearer token, keeps it in sessionStorage only, and renders API
 * responses with textContent so creator-supplied strings can never inject markup.
 */
export function dashboardHtml(nonce: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TeamShare Agent</title>
<style nonce="${nonce}">
body{font:14px system-ui,sans-serif;margin:1.5rem;max-width:60rem;color:#222}
h1{font-size:1.3rem}h2{font-size:1.05rem;margin-top:1.5rem}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ddd;padding:.3rem;text-align:left}
button{margin:.1rem}.warn{color:#a40}.err{color:#b00}pre{background:#f5f5f5;padding:.5rem;overflow:auto;max-height:20rem}
label{display:block;margin:.3rem 0}textarea{width:100%;height:6rem}
</style>
</head>
<body>
<h1>TeamShare Agent (local dashboard)</h1>
<p>Paste the control token from <code>control.token</code> in the Agent data directory. It is kept only for this browser tab.</p>
<label>Token <input id="token" type="password" size="70" autocomplete="off"></label>
<button id="connect">Connect</button> <span id="msg" role="status"></span>
<section id="main" hidden>
<h2>Agent</h2><div id="agent"></div>
<p><button id="pause">Pause</button><button id="resume">Resume</button></p>
<h2>Creators</h2>
<table><thead><tr><th>Creator</th><th>State</th><th>Storage used / allocated</th><th>Live used / allocated</th><th>Health</th><th>Actions</th></tr></thead><tbody id="creators"></tbody></table>
<h2>Enroll from invitation</h2>
<label>Invitation JSON<textarea id="inv"></textarea></label>
<label>Storage allocation <input id="st" value="1GiB"></label>
<label>Live allocation <input id="lv" value="0"></label>
<label><input id="consent" type="checkbox"> I consent to store this creator's content</label>
<button id="enroll">Enroll</button>
<details><summary>Diagnostics</summary><pre id="diag"></pre></details>
</section>
<script nonce="${nonce}">
const $=(id)=>document.getElementById(id);
const tok=()=>sessionStorage.getItem("ts-token")||"";
const fmt=(n)=>{const u=["B","KiB","MiB","GiB","TiB"];let i=0;while(n>=1024&&i<4){n/=1024;i++}return n.toFixed(i?1:0)+" "+u[i]};
async function api(method,path,body){
  const r=await fetch(path,{method,headers:{authorization:"Bearer "+tok(),...(body?{"content-type":"application/json"}:{})},body:body?JSON.stringify(body):undefined});
  const j=await r.json().catch(()=>({}));
  if(!r.ok)throw new Error(j.message||j.error||("HTTP "+r.status));
  return j;
}
function say(t,cls){const m=$("msg");m.textContent=t;m.className=cls||""}
function cell(tr,t){const td=document.createElement("td");td.textContent=t;tr.appendChild(td);return td}
function btn(td,label,fn){const b=document.createElement("button");b.textContent=label;b.onclick=()=>fn().then(refresh).catch(e=>say(e.message,"err"));td.appendChild(b)}
async function refresh(){
  const s=await api("GET","/v1/status");
  $("main").hidden=false;
  const t=s.modules.teamshare;
  $("agent").textContent="Agent "+s.agent.id.slice(0,16)+"… region "+s.agent.region+" · "+(t.participating?"participating":"not participating")+(t.paused?" (paused)":"")+" · peers "+t.peers.filter(p=>p.connected).length+" · fetched "+fmt(t.transfer.fetchedBytes)+" · served "+fmt(t.transfer.servedBytes);
  const tb=$("creators");tb.replaceChildren();
  for(const c of t.creators){
    const tr=document.createElement("tr");
    cell(tr,c.name+" ("+c.creator.slice(0,12)+"…)");
    cell(tr,c.state);
    cell(tr,fmt(c.used.storage)+" / "+fmt(c.allocation.storageBytes));
    cell(tr,fmt(c.used.live)+" / "+fmt(c.allocation.liveBytes));
    const h=c.health;const hc=cell(tr,h?("worst "+h.worstReplicas+", under-replicated "+h.underReplicated.length+(h.insufficientCapacity?" · insufficient capacity":"")):"–");
    if(h&&(h.underReplicated.length||h.insufficientCapacity))hc.className="warn";
    const a=cell(tr,"");
    btn(a,"Set storage",async()=>{const v=prompt("New storage allocation (e.g. 5GiB)");if(v)await api("PUT","/v1/teamshare/creators/"+c.creator+"/allocation",{storageBytes:v,liveBytes:c.allocation.liveBytes})});
    btn(a,"Leave",async()=>{if(confirm("Leave gracefully? Data is released once other copies exist or the grace period ends."))await api("POST","/v1/teamshare/creators/"+c.creator+"/leave",{mode:"graceful"})});
    btn(a,"Purge now",async()=>{if(confirm("Delete this creator's data immediately?"))await api("POST","/v1/teamshare/creators/"+c.creator+"/leave",{mode:"immediate"})});
    btn(a,"Block",async()=>{if(confirm("Purge and block this creator?"))await api("POST","/v1/teamshare/creators/"+c.creator+"/block")});
    tb.appendChild(tr);
  }
  $("diag").textContent=JSON.stringify(s,null,2);
}
$("connect").onclick=()=>{sessionStorage.setItem("ts-token",$("token").value.trim());refresh().then(()=>say("connected")).catch(e=>say(e.message,"err"))};
$("pause").onclick=()=>api("POST","/v1/teamshare/pause").then(refresh).catch(e=>say(e.message,"err"));
$("resume").onclick=()=>api("POST","/v1/teamshare/resume").then(refresh).catch(e=>say(e.message,"err"));
$("enroll").onclick=()=>{let inv;try{inv=JSON.parse($("inv").value)}catch{return say("invitation is not JSON","err")}
  api("POST","/v1/teamshare/enroll",{invitation:inv,storageBytes:$("st").value,liveBytes:$("lv").value,consent:$("consent").checked}).then(()=>{say("enrolled");return refresh()}).catch(e=>say(e.message,"err"))};
if(tok())refresh().catch(()=>undefined);
setInterval(()=>{if(tok()&&!$("main").hidden)refresh().catch(()=>undefined)},5000);
</script>
</body>
</html>`;
}
