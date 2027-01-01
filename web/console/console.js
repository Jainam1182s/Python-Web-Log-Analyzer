"use strict";
const $ = id => document.getElementById(id);
let token, role, last, cursor, recordCursor, query, registration;
const stamp = t => t ? new Date(t*1000).toISOString().slice(0,19).replace("T"," ")+" UTC" : "never";
const node = (tag,text) => {
  const n=document.createElement(tag);
  n.textContent=text;
  return n;
};
const json = value => node("pre",JSON.stringify(value,null,2));
function action(fn){
  return async event => {
    event?.preventDefault();
    $("message").textContent="";
    try {await fn()} catch(e){$("message").textContent=e.message}
  };
}
async function api(path, body){
  const result=await fetch("/"+path,{headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},
    method:body?"POST":"GET",body:JSON.stringify(body),cache:"no-store"});
  if(result.status===403 && role) location.reload();
  if(!result.ok) throw Error((await result.json()).detail || "Request failed");
  return result.json();
}
function incident(row){
  const card=node("details","");
  const heading=node("summary","");
  const priority=node("strong",row.priority);
  priority.className="severity "+row.priority;
  heading.append(node("span","#"+row.id),priority,node("b",row.rule),
    node("span",row.status+(row.owner?" / "+row.owner:"")));
  card.append(heading);
  card.append(node("p","Created "+stamp(row.created)));
  if(row.due){
    const due=node("p",(row.late?"Overdue since ":"Review by ")+stamp(row.due));
    due.className=row.late?"overdue":"";
    card.append(due);
  }
  if(role==="viewer") return card;
  const detail=JSON.parse(row.detail);
  const raw=node("details","");
  raw.append(node("summary","Detection details"),json(detail));
  const inspect=node("button","View verified timeline");
  const evidence=node("div","");
  inspect.onclick=action(async()=>{
    const data=await api("incident/"+row.id+"/timeline");
    evidence.replaceChildren(node("h3","Verified context · "+data.events.length+" of "+data.total),
      node("p","Related records can be benign. The CSV includes all retained context within the export limit."));
    for(const e of data.events){
      const item=node("details","");
      item.append(node("summary",[e.timestamp,e.source,e.status||e.action,e.account||e.ip].join(" · ")),json(e));
      evidence.append(item);
    }
    evidence.append(node("h3","Review history · latest 25"));
    if(!data.reviews.length)evidence.append(node("p","No recorded changes."));
    for(const h of data.reviews)evidence.append(node("p",[stamp(h.at),h.actor,h.status,h.owner||"Unassigned"].join(" · ")));
  });
  card.append(node("p",row.entity+" · "+(detail.reason||detail.next_check||row.rule)),raw,inspect,evidence);
  const state=$("filter").cloneNode(true),owner=node("input",""),note=node("textarea",""),save=node("button","Save review");
  state.removeAttribute("id");
  state.firstElementChild.remove();
  state.value=row.status;
  state.setAttribute("aria-label","Status");
  owner.setAttribute("aria-label","Owner alias");
  note.setAttribute("aria-label","Evidence and decision");
  owner.placeholder="Owner alias";
  owner.value=row.owner;
  note.placeholder="Evidence and decision";
  note.value=row.note;
  save.onclick=action(async()=>{
    await api("incident/"+row.id,{revision:row.revision,status:state.value,owner:owner.value,note:note.value});
    await refresh(false);
  });
  const tools=node("nav","");
  tools.setAttribute("aria-label","Reports for incident "+row.id);
  for(const kind of ["pdf","csv"]){
    const button=node("button",kind==="pdf"?"Download PDF summary":"Download evidence CSV");
    button.onclick=action(async()=>{
      if(state.value!==row.status || owner.value!==row.owner || note.value!==row.note)
        throw Error("Save your review before downloading.");
      button.disabled=true;
      try{
        const response=await fetch("/incident/"+row.id+"/report/"+kind+"?revision="+row.revision,{
          headers:{Authorization:"Bearer "+token},cache:"no-store"});
        if(response.status===403){location.reload();return}
        if(!response.ok) throw Error((await response.json()).detail||"Export failed");
        const link=node("a","");
        link.download="incident-"+row.id+"."+kind;
        link.href=URL.createObjectURL(await response.blob());
        link.click();
        setTimeout(()=>URL.revokeObjectURL(link.href),30000);
      }finally{button.disabled=false}
    });
    tools.append(button);
  }
  card.append(state,owner,note,save,node("p","Reports include saved notes and verified context. Keep downloads private."),tools);
  return card;
}
async function queue(older=false){
  const params=new URLSearchParams({priority:$("level").value,status:$("filter").value,late:$("late").checked});
  if(older)params.set("before",cursor);
  const rows=await api("alerts?"+params);
  if(!older) $("alerts").replaceChildren();
  if(!older&&!rows.length) $("alerts").append(node("p","No matching incidents."));
  $("alerts").append(...rows.map(incident));
  cursor=rows.at(-1)?.id;
  $("older").hidden=rows.length<50;
}
async function records(older=false){
  if(!older) query=Object.fromEntries(new FormData($("search")));
  const rows=await api("evidence"+(older?"?before="+recordCursor:""),query);
  if(!older) $("records").replaceChildren();
  if(!rows.length) $("records").append(node("p","No records found."));
  rows.forEach(r=>{
    const card=node("details","");
    card.append(node("summary",(r.valid?"Verified":"INTEGRITY ERROR")+" · "+r.origin+" · "+r.event.timestamp),json(r.event));
    $("records").append(card);
  });
  recordCursor=rows.at(-1)?.id;
  $("more").hidden=rows.length<50;
}
function configure(data){
  const p=data.policy;
  $("indicators").value=p.indicators.join("\n");
  $("sigma").value=p.sigma;
  $("rules").replaceChildren(...data.names.map(name=>{
    const label=node("label",""),box=node("input","");
    label.className="check";
    box.type="checkbox";
    box.checked=!p.disabled.includes(name);
    box.value=name;
    label.append(box,node("span",name));
    if(name in data.limits){
      const limit=node("input","");
      limit.type="number";limit.min=1;limit.max=100;
      limit.value=p.thresholds[name]??data.limits[name];
      limit.setAttribute("aria-label",name+" threshold");
      label.append(limit);
    }
    return label;
  }));
}
async function policy(preview){
  const p={disabled:[],thresholds:{},sigma:$("sigma").value,indicators:$("indicators").value.split(/\s+/).filter(Boolean)};
  for(const item of $("rules").children){
    const [check,limit]=item.querySelectorAll("input");
    if(!check.checked) p.disabled.push(check.value);
    if(limit) p.thresholds[check.value]=Number(limit.value);
  }
  $("result").textContent=JSON.stringify(await api("policy?preview="+preview,p),null,2);
}
let copying=false;
async function listCopies(preferred){
  const select=$("copies");
  const selected=preferred || select.value;
  const items=await api("backups");
  select.replaceChildren(...items.map(x=>new Option(
    stamp(x.created)+" · "+Math.ceil(x.size/1024)+" KiB · "+x.id.slice(-8),x.id)));
  if(!items.length)select.append(new Option("No backups yet",""));
  if(items.some(x=>x.id===selected))select.value=selected;
  select.disabled=$("recover").disabled=copying || !select.value;
}
async function copyJournal(restore){
  const selected=$("copies").value;
  if(copying || (restore&&!selected))return;
  copying=true;
  $("backup").disabled=$("recover").disabled=$("copies").disabled=true;
  const status=$("copyStatus");
  status.textContent=restore?"Restoring and verifying a separate copy…":"Backing up and checking the journal…";
  try{
    const path=restore?"backups/"+encodeURIComponent(selected)+"/restore":"backups";
    const result=await api(path,{});
    const {events,alerts,reviews}=result.counts;
    const count=(n,label)=>n+" "+label+(n===1?"":"s");
    status.textContent=(restore?"Restored and verified. Active journal unchanged. ":"Backup verified. ")+
      [count(events,"event"),count(alerts,"incident"),count(reviews,"review")].join(" · ")+". "+
      "Server location under WLA_HOME: "+result.location+
      (restore?" · Offline copy. Validate before switching services.":"");
    if(result.recent.length){
      status.append(node("br",""),node("span","Latest recovered incidents · "+
        result.recent.map(row=>"#"+row.id+" "+row.priority+" / "+row.status).join(" · ")));
    }
    if(!restore)await listCopies(result.id);
    const d=await api("summary");
    if(d.audit)showAudit(d);
  }catch(e){
    if(status.textContent.endsWith("…"))status.textContent=e.message;
    else $("message").textContent="Refresh to update the list and audit history.";
  }finally{
    copying=false;
    $("backup").disabled=false;
    $("copies").disabled=$("recover").disabled=!$("copies").value;
  }
}
function showAudit(d){
  $("audit").replaceChildren(...d.audit.map(r=>node("p",stamp(r.at)+" / "+r.actor+" / "+r.action)));
}
$("backup").onclick=action(()=>copyJournal(false));
$("recover").onclick=action(()=>copyJournal(true));
async function refresh(reset=true){
  const d=await api("summary");
  role=d.role;
  $("login").hidden=true;
  $("login").style.display="none";
  document.querySelector("main").hidden=false;
  $("investigate").hidden=role==="viewer";
  $("protection").hidden=$("manage").hidden=role!=="admin";
  const ok=Date.now()/1000-d.worker<120&&!d.error;
  $("health").classList.toggle("attention",!ok || Boolean(d.gap || d.overflow));
  $("health").textContent=d.actor+" / "+role+" · Worker "+(ok?"online":"requires attention")+" · Last check "+stamp(d.worker)+
    (d.error?" / "+d.error:"")+(d.gap?" / Source ID gap at "+stamp(d.gap):"")+(d.overflow?" · Context truncated at "+stamp(d.overflow):"");
  $("inputs").hidden=role!=="admin";
  if(role==="admin"){
    $("inputs").querySelector("summary").textContent="Storage and source activity · "+d.quiet_count+" quiet";
    $("activity").replaceChildren(node("p",d.free_mb+" MiB free on journal drive"),
      node("p",d.quiet_count+" sources quiet for at least "+d.quiet_minutes+" min. Check expected traffic and collector connectivity. Showing up to 20 sources, quietest first."),
      ...Object.entries(d.inputs).map(([name,t])=>node("p",name+" / "+stamp(t))));
  }
  $("targets").textContent="Open incidents · Review within "+Object.entries(d.review_minutes).map(([p,t])=>p+" "+t+" min").join(" / ");
  $("metrics").replaceChildren(...Object.entries({...d.counts,Overdue:d.overdue,Queued:d.pending,"Oldest wait":d.wait_seconds+" s","Rejected batches":d.rejected_batches,"Cloud skips":d.cloud_skips,"Pending deliveries":d.notifications}).map(([k,v])=>{
    const metric=node("span",k);
    metric.append(node("b",v));
    if(k==="Overdue" && v>0)metric.className="attention";
    return metric;
  }));
  $("reports").replaceChildren(...d.reports.map(r=>node("p",r.period+" / "+(Object.entries(JSON.parse(r.summary)).map(([k,v])=>k+" "+v).join(", ")||"No alerts recorded"))));
  if(role==="admin"){
    if(reset) configure(d);
    showAudit(d);
    if(!copying)try{await listCopies()}catch(e){$("copyStatus").textContent=e.message}
  }
  await queue();
}
$("login").onsubmit=action(async()=>{token=$("key").value;$("key").value="";await refresh()});
$("logout").onclick=()=>location.reload();
$("refresh").onclick=action(()=>refresh());
$("filter").onchange=$("level").onchange=action(()=>queue());
$("late").onchange=action(()=>{
  $("filter").disabled=$("late").checked;
  if($("late").checked)$("filter").value="Open";
  else $("filter").value="";
  return queue();
});
$("older").onclick=action(()=>queue(true));
$("search").onsubmit=action(()=>records());
$("more").onclick=action(()=>records(true));
$("preview").onclick=action(()=>policy(true));
$("apply").onclick=action(()=>policy(false));
$("notify").onclick=action(async()=>{
  if(!("Notification" in window)||!("serviceWorker" in navigator)||await Notification.requestPermission()!=="granted") throw Error("Notifications unavailable or blocked.");
  registration=await navigator.serviceWorker.ready;
  last=(await api("alerts"))[0]?.id||0;
  $("notify").textContent="Alerts enabled while open";
  $("notify").disabled=true;
});
if("serviceWorker" in navigator) navigator.serviceWorker.register("/worker.js").catch(()=>{$("notify").hidden=true});
setInterval(async()=>{
  if(last===undefined)return;
  try {
    const rows=await api("alerts");
    if(rows.some(r=>r.id>last&&["High","Critical"].includes(r.priority)))
      await registration.showNotification("Web Log Analyzer",{body:"New priority incident. Refresh the private console."});
    last=rows[0]?.id||last;
  }catch{$("message").textContent="Notification connection interrupted."}
},30000);
