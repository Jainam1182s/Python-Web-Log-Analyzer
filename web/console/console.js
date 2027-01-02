"use strict";
const $ = id => document.getElementById(id);
let role, last, cursor, recordCursor, query, registration, reviewMinutes;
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
async function api(path, body, poll=false){
  const result=await fetch("/"+path,{headers:{...(poll?{"X-WLA-Poll":"1"}:{}),"X-WLA-Console":"1","Content-Type":"application/json"},
    method:body?"POST":"GET",body:JSON.stringify(body),cache:"no-store"});
  if(result.status===403 && role) location.replace("/");
  if(result.status===429) throw Error("Too many requests. Wait a minute before retrying.");
  if(result.status===413) throw Error("Request too large. Reduce the batch and retry.");
  if(!result.ok) throw Error((await result.json()).detail || "Request failed");
  return result.json();
}
// Ignore superseded searches and keep existing content in place during refresh.
const active=new WeakMap();
async function loadInto(target,path,body){
  const marker={};
  active.set(target,marker);
  target.setAttribute("aria-busy","true");
  const timer=setTimeout(()=>{
    if(active.get(target)===marker)target.classList.add("loading");
  },140);
  try{
    const result=await api(path,body);
    return active.get(target)===marker?result:null;
  }catch(error){
    if(active.get(target)===marker)throw error;
    return null;
  }finally{
    clearTimeout(timer);
    if(active.get(target)===marker){
      target.classList.remove("loading");
      target.removeAttribute("aria-busy");
      active.delete(target);
    }
  }
}
function empty(title,description,label,callback){
  const box=node("div","");
  box.className="empty";
  box.append(node("strong",title),node("p",description));
  if(label)box.append(control(label,callback));
  return box;
}
function incident(row){
  const card=node("details","");
  const heading=node("summary","");
  const priority=node("strong",row.priority);
  priority.className="severity "+row.priority;
  const label=r=>r.status+(r.owner?" / "+r.owner:"");
  const current=node("span",label(row));
  heading.append(node("span","#"+row.id),priority,node("b",row.rule),current);
  card.append(heading);
  card.append(node("p","Created "+stamp(row.created)));
  const dueLabel=node("p","");
  function updateDeadline(){
    dueLabel.hidden=row.status!=="Open"||!reviewMinutes[row.priority];
    if(dueLabel.hidden)return;
    const deadline=row.created+60*reviewMinutes[row.priority];
    const late=deadline*1000<=Date.now();
    dueLabel.textContent=(late?"Overdue since ":"Review by ")+stamp(deadline);
    dueLabel.classList.toggle("overdue",late);
  }
  updateDeadline();
  card.append(dueLabel);
  if(["viewer","auditor"].includes(role)) return card;
  const detail=JSON.parse(row.detail);
  const raw=node("details","");
  raw.append(node("summary","Detection details"),json(detail));
  const inspect=node("button","View verified timeline");
  const evidence=node("div","");
  inspect.onclick=action(async()=>{
    const data=await loadInto(evidence,"incident/"+row.id+"/timeline");
    if(!data)return;
    evidence.replaceChildren(node("h3","Verified context · "+data.events.length+" of "+data.total),
      node("p",data.assessment),node("p","Times are UTC. The CSV includes all retained context within the export limit."));
    for(const e of data.events){
      const item=node("details","");
      item.append(node("summary",[e.timestamp,e.source,e.method,e.status||e.action,e.url,e.account||e.ip].filter(Boolean).join(" · ")),json(e));
      evidence.append(item);
    }
    evidence.append(node("h3","Review history · latest 25"));
    if(!data.reviews.length)evidence.append(node("p","No recorded changes."));
    for(const h of data.reviews)evidence.append(node("p",[stamp(h.at),h.actor,h.status,h.owner||"Unassigned"].join(" · ")));
  });
  card.append(node("p",row.entity+" · "+(typeof detail.reason==="string"?detail.reason:detail.next_check||"Inspect the detection details and baseline before deciding.")),raw,inspect,evidence);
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
  const feedback=node("p","");
  for(const field of [state,owner,note])field.oninput=()=>{feedback.textContent="Unsaved changes";};
  feedback.setAttribute("role","status");
  feedback.className="feedback";
  save.onclick=action(async()=>{
    const draft={revision:row.revision,status:state.value,owner:owner.value,note:note.value};
    const controls=[state,owner,note,save,inspect,...tools.querySelectorAll("button")];
    controls.forEach(el=>el.disabled=true);
    current.textContent=label(draft)+" · Saving…";
    feedback.textContent="Saving review…";
    card.setAttribute("aria-busy","true");
    try{
      const confirmation=await api("incident/"+row.id,draft);
      Object.assign(row,draft,{revision:confirmation.revision});
      feedback.textContent="Review saved.";
      updateDeadline();
      if(($("filter").value && $("filter").value!==row.status) ||
         ($("late").checked && (dueLabel.hidden||!dueLabel.classList.contains("overdue")))){
        feedback.textContent+=" This incident will leave the filtered list on refresh.";
      }
      active.delete(evidence);
      evidence.removeAttribute("aria-busy");
      evidence.classList.remove("loading");
      evidence.replaceChildren();
    }catch(error){
      feedback.textContent="Save unconfirmed. Your draft is still here. "+error.message;
      return;
    }finally{
      current.textContent=label(row);
      card.removeAttribute("aria-busy");
      controls.forEach(el=>el.disabled=false);
    }
    try{await refresh(false,true)}
    catch{feedback.textContent="Review saved. Refresh to update the totals."}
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
          headers:{"X-WLA-Console":"1"},cache:"no-store"});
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
  card.append(state,owner,note,save,feedback,node("p","Reports include saved notes and verified context. Keep downloads private."),tools);
  return card;
}
async function queue(older=false){
  const params=new URLSearchParams({priority:$("level").value,status:$("filter").value,late:$("late").checked});
  if(older)params.set("before",cursor);
  const rows=await loadInto($("alerts"),"alerts?"+params);
  if(!rows)return;
  if(!older) $("alerts").replaceChildren();
  if(!older&&!rows.length){
    const filtered=$("level").value||$("filter").value||$("late").checked;
    $("alerts").append(filtered ?
      empty("No matching incidents.","Try a different priority or review state.","Clear filters",async()=>{
        $("level").value=$("filter").value="";
        $("late").checked=$("filter").disabled=false;
        await queue();
      }) :
      empty("No incidents yet","Check source activity and the worker status before concluding the feed is quiet.","Refresh queue",()=>queue()));
  }
  $("alerts").append(...rows.map(incident));
  cursor=rows.at(-1)?.id;
  $("older").hidden=rows.length<50;
}
async function records(older=false){
  if(!older) query=Object.fromEntries(new FormData($("search")));
  const rows=await loadInto($("records"),"evidence"+(older?"?before="+recordCursor:""),query);
  if(!rows)return;
  if(!older) $("records").replaceChildren();
  if(!rows.length&&!older)$("records").append(empty("No evidence found","Check the exact identifier and UTC dates.","Reset search",()=>{
    $("search").reset();
    $("records").replaceChildren();
    $("search").elements.ip.focus();
  }));
  rows.forEach(r=>{
    const card=node("details","");
    card.append(node("summary",(r.valid?"Verified":"INTEGRITY ERROR")+" · "+r.origin+" · "+r.event.timestamp),json(r.event));
    $("records").append(card);
  });
  recordCursor=rows.at(-1)?.id;
  $("more").hidden=rows.length<50;
}
$("analytics").onsubmit=action(async()=>{
  const fields=$("analytics").elements;
  if(fields.lookback.valueAsNumber<fields.frequency.valueAsNumber)throw Error("Increase the lookback to cover the interval.");
  const body={};
  for(const f of fields)if(f.name)body[f.name]=f.type==="checkbox"?f.checked:f.type==="number"?f.valueAsNumber:f.value.trim();
  await api("analytics",body);
  $("analyticsStatus").textContent="Saved. Changes apply on the next worker cycle.";
});
$("analytics").oninput=()=>{$("analyticsStatus").textContent=""};
$("spikes").ontoggle=action(async()=>{
  if(!$("spikes").open)return;
  const signals=await api("analytics/signals");
  $("signals").replaceChildren(...signals.map(s=>node("p",[s.mode,s.stamp,s.origin,s.ip,"Record "+s.event,s.reason].join(" · "))));
  if(!signals.length)$("signals").textContent="No request spikes recorded.";
});
function configure(data){
  for(const [key,value] of Object.entries(data.analytics)){
    const field=$("analytics").elements.namedItem(key);
    if(field.type==="checkbox")field.checked=value;
    else field.value=value;
  }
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
async function refresh(reset=true,keepQueue=false){
  const d=await loadInto($("metrics"),"summary");
  if(!d)return;
  role=d.role;
  reviewMinutes=d.review_minutes;
  $("guidance").textContent={
    admin:"Check source activity and storage, then review overdue incidents.",
    analyst:"Open an incident, verify the timeline and save your decision before exporting.",
    viewer:"Read-only queue. Ask an analyst to review any incident that needs investigation.",
    auditor:"Review incident status and recent audit history. Evidence is restricted.",
    executive:"Review open incidents, overdue decisions and trends in the period reports."
  }[role];
  $("login").hidden=true;
  $("login").style.display="none";
  document.querySelector("main").hidden=false;
  $("investigate").hidden=!["admin","analyst"].includes(role);
  $("queuePanel").hidden=$("notify").hidden=role==="executive";
  $("auditPanel").hidden=!["admin","auditor"].includes(role);
  if(role==="auditor")showAudit(d);
  $("protection").hidden=$("manage").hidden=role!=="admin";
  const ok=Date.now()/1000-d.worker<120&&!d.error;
  $("health").classList.toggle("attention",!ok || Boolean(d.gap || d.overflow));
  $("health").textContent=d.actor+" / "+role+" · Worker "+(ok?"online":"requires attention")+" · Last check "+stamp(d.worker)+
    (d.error?" / "+d.error:"")+(d.gap?" / Source ID gap at "+stamp(d.gap):"")+(d.overflow?" · Context truncated at "+stamp(d.overflow):"");
  $("inputs").hidden=role!=="admin";
  const sections={queuePanel:"Incidents",investigate:"Evidence",periods:"Reports",
    inputs:"Sources",protection:"Recovery",manage:"Settings",auditPanel:"Audit"};
  $("sections").replaceChildren(...Object.entries(sections).filter(([id])=>!$(id).hidden)
    .map(([id,title])=>{
      const link=node("a",title);
      link.href="#"+id;
      link.onclick=()=>{
        const target=$(id);
        if(target.tagName==="DETAILS")target.open=true;
        target.tabIndex=-1;
        target.focus();
      };
      return link;
    }));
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
  if(!d.reports.length)$("reports").append(empty("No scheduled reports yet","The worker prepares summaries for completed UTC periods."));
  if(role==="admin"){
    const copy=d.automatic_backup;
    $("automatic").textContent="Last automatic journal backup · "+stamp(copy.last)+
      (copy.error?" · Failed ("+copy.error+"). Check storage and the evidence key. Retry after "+stamp(copy.retry):"");
    if(reset) configure(d);
    if($("access").open)await directory();
    showAudit(d);
    if(!copying)try{await listCopies()}catch(e){$("copyStatus").textContent=e.message}
  }
  if(role!=="executive"&&!keepQueue)await queue();
}
async function login(body){
  const response=await fetch("/identity/login",{method:"POST",headers:{"X-WLA-Console":"1","Content-Type":"application/json"},body:JSON.stringify(body)});
  if(!response.ok)throw Error(response.status===429?"Wait a minute and retry.":"Sign-in failed. Check your access with the administrator.");
  const session=await response.json();
  setTimeout(()=>location.replace("/"),Math.max(0,session.expires*1000-Date.now()));
  await refresh();
}
$("login").onsubmit=action(async()=>{const key=$("key").value;$("key").value="";await login({key})});
$("logout").onclick=action(async()=>{try{await api("identity/logout",{})}finally{location.replace("/")}});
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
    const rows=await api("alerts",undefined,true);
    if(rows.some(r=>r.id>last&&["High","Critical"].includes(r.priority)))
      await registration.showNotification("Web Log Analyzer",{body:"New priority incident. Refresh the private console."});
    last=rows[0]?.id||last;
  }catch{$("message").textContent="Notification connection interrupted."}
},30000);

// OIDC public client. Only the one-use verifier lives across the redirect.
const encode=bytes=>btoa(String.fromCharCode(...bytes)).replaceAll("+","-").replaceAll("/","_").replaceAll("=","");
async function identity(){
  const query=new URLSearchParams(location.search);
  if(query.has("code") || query.has("error"))history.replaceState(null,"","/");
  const config=await api("identity/config");
  if(!config.issuer || config.redirect!==location.origin+"/")return;
  $("sso").hidden=false;
  $("grant").onchange=()=>{
    const collector=$("grant").value==="agent";
    $("subjectLabel").hidden=collector;
    if(collector)$("subject").value="";
  };
  $("grant").onchange();
  $("sso").onclick=action(async()=>{
    const fresh=()=>encode(crypto.getRandomValues(new Uint8Array(32)));
    const verifier=fresh(),state=fresh(),nonce=fresh();
    const challenge=encode(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(verifier))));
    sessionStorage.setItem("wla.login",JSON.stringify({verifier,state,nonce}));
    const params=new URLSearchParams({client_id:config.client,response_type:"code",scope:"openid",state,nonce,
      redirect_uri:config.redirect,code_challenge:challenge,code_challenge_method:"S256"});
    location.assign(config.issuer+"/protocol/openid-connect/auth?"+params);
  });
  if(query.has("code")||query.has("error")){
    const pending=JSON.parse(sessionStorage.getItem("wla.login")||"null");
    sessionStorage.removeItem("wla.login");
    if(!pending || query.get("state")!==pending.state || !query.has("code"))throw Error("Sign-in interrupted. Start again.");
    await login({...pending,code:query.get("code")});
  }
}
identity().catch(()=>{$("message").textContent="Organization login unavailable or expired."});
let concealTimer;
function conceal(){
  $("secret").textContent="";
  $("issued").hidden=true;
}
$("conceal").onclick=conceal;
async function change(body){
  conceal();
  const result=await api("identity/manage",body);
  if(result.key){
    $("secret").textContent=result.key;
    $("issued").hidden=false;
    clearTimeout(concealTimer);
    concealTimer=setTimeout(conceal,60000);
  }
  await directory();
}
$("enroll").onsubmit=action(async()=>{
  await change({action:"create",name:$("alias").value,role:$("grant").value,subject:$("subject").value.trim()});
  $("enroll").reset();
  $("grant").onchange?.();
});
function control(label,fn){
  const button=node("button",label);
  button.onclick=action(fn);
  return button;
}
async function directory(){
  const data=await api("identity/directory");
  $("members").replaceChildren(...data.members.map(m=>{
    const row=node("div","");
    row.className="member";
    const role=m.role==="agent"?"Web log collector":m.role;
    row.append(node("span",m.name+" / "+role+" · "+(m.disabled?"Disabled":"Expires "+stamp(m.expires))));
    const update=(op,role)=>change({action:op,name:m.name,role});
    if(m.role!=="agent" && !m.disabled){
      const roles=$("grant").cloneNode(true);
      roles.removeAttribute("id");
      roles.querySelector('option[value="agent"]').remove();
      roles.value=m.role;
      roles.setAttribute("aria-label","Role for "+m.name);
      row.append(roles,control("Change role",async()=>{
        if(confirm("Change "+m.name+" to "+roles.value+" and end all sessions?"))await update("role",roles.value);
      }));
    }
    row.append(control(m.sso?"Renew":"Replace key",async()=>{
      if(confirm("Renew access and invalidate previous sessions for "+m.name+"?"))await update(m.sso?"renew":"rotate");
    }));
    if(!m.disabled)row.append(control("Disable",async()=>{
      if(confirm("Disable "+m.name+" and revoke access?"))await update("disable");
    }));
    return row;
  }));
  $("sessions").replaceChildren(...data.sessions.map(s=>{
    const row=node("div","");
    row.className="member";
    row.append(node("span",s.name+" · Last active "+stamp(s.seen)),control("Revoke",async()=>{
      await api("identity/revoke",{handle:s.handle});
      await directory();
    }));
    return row;
  }));
  $("history").replaceChildren(...data.history.map(r=>node("p",stamp(r.at)+" · "+r.actor+" · "+r.action)));
}
$("access").ontoggle=action(async()=>{
  if($("access").open)await directory();
  else conceal();
});
