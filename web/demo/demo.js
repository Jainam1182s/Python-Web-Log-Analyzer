// Small-fixture implementation. Python parity is checked by test_upgrade.py.
function prepareEvents(rows, dedup){
  const seen=new Set(), events=[];
  for(const e of rows){
    const key=JSON.stringify([e.timestamp,e.ip,e.source,e.action,e.account||"",e.session_id||"",
      e.method||"",e.url||"",e.status||0,e.size||0,e.protocol||""]);
    if(!dedup || !seen.has(key))events.push(e);
    seen.add(key);
  }
  return {events,repeats:rows.length-seen.size};
}

function analyze(events, rules, minutes, limits, varied=false) {
  const findings = [];
  for (const [name, source, values, key, fallback, priority, advice] of rules) {
    const minimum = limits[name] ?? fallback;
    const groups = new Map();
    for (const e of events) {
      const id = e[key];
      if (!id || (source !== "*" && e.source !== source)) continue;
      if (values.length && !values.includes(source === "access" ? e.status : e.action)) continue;
      if (!groups.has(id)) groups.set(id, []);
      groups.get(id).push(e);
    }
    for (const [entity, group] of groups) {
      const distinct = {"Session IP changes":"ip","Failures across accounts":"account","Missing path diversity":"url"}[name];
      const guard=varied && name==="Missing paths";
      const field=guard?"url":distinct;
      let first=0, best=null;
      const seen=new Map();
      for (let i=0;i<group.length;i++) {
        const e=group[i];
        while(first<i && Date.parse(e.timestamp)-Date.parse(group[first].timestamp)>minutes*60000){
          const old=group[first++][field];
          if(field && seen.get(old)===first-1)seen.delete(old);
        }
        if(field)seen.set(e[field],i);
        if(guard && seen.size<2)continue;
        const sequence = name === "Success after failures";
        if (sequence && e.action !== "success") continue;
        const score = distinct ? seen.size : i-first+1-Number(sequence);
        if (score >= minimum && (!best || score > best.score)) {
          best = {rule:name, priority, group:key, entity, score, threshold:minimum,
            start:group[first].timestamp, end:e.timestamp, events:i-first+1, advice, first};
        }
        if (sequence) first=i+1;
      }
      if (best) {
        best.hits=group.slice(best.first,best.first+best.events);
        delete best.first;
        best.risk=Math.min(100,({High:70,Medium:40,Low:15})[priority]+
          Math.min(20,5*(best.score-minimum))+(new Set(best.hits.map(x=>x.ip)).size>1?10:0));
        findings.push(best);
      }
    }
  }
  const rank = {High:0, Medium:1, Low:2};
  return findings.sort((a,b)=>rank[a.priority]-rank[b.priority] || b.risk-a.risk);
}

// Small synthetic walkthrough. The full behavior engine runs in Python.
function identityPreview(events, policy, minutes) {
  const alerts=[];
  function signal(n, hits, score, confidence) {
    const [rule,threshold,priority,technique,advice]=policy[n];
    if(!hits.length || score<threshold)return;
    const start=hits[0].timestamp, end=hits.at(-1).timestamp;
    if(Date.parse(end)-Date.parse(start)>minutes*60000)return;
    alerts.push({rule,threshold,priority,technique,advice,start,end,group:"account",entity:hits[0].account,
      hits,events:hits.length,score,risk:85,critical:true,confidence});
  }
  const prompts=events.filter(e=>e.action==="mfa");
  signal(21,prompts,prompts.length,"Indicator");
  const exports=events.filter(e=>e.action==="export");
  signal(38,exports,exports[0]?.records||0,"Indicator");
  const chain=events.filter(e=>["success","role_change","export"].includes(e.action));
  if(chain[0]?.action==="success")signal(40,chain,chain.length-1,"Corroborated signals");
  return alerts;
}

// Only the five-event synthetic exercise uses this guided preview.
function chainPreview(rows, threshold) {
  if(rows.length!==5)return false;
  const [a,b,c,login,operation]=rows;
  const at=e=>Date.parse(e.timestamp);
  return threshold<=3 && rows.every(e=>e.account===login.account) &&
    [a,b,c].every(e=>e.action==="failure" && at(e)<at(login) && at(login)-at(e)<=300000) &&
    login.action==="success" && operation.action==="export" &&
    at(operation)>at(login) && at(operation)-at(login)<=300000;
}

function start({events, rules, cases, httpAlerts, attack, policy, targets}) {
  const el = id => document.getElementById(id);
  const node = (tag,text) => {
    const item = document.createElement(tag);
    item.textContent = text;
    return item;
  };
  for(const [name,,priority,,advice] of Object.values(policy)){
    const tr=node("tr","");
    for(const label of [name,priority,advice])tr.append(node("td",label));
    el("catalog").append(tr);
  }
  const clock = stamp => stamp.slice(0,19).replace('T',' ');
  const cursor = el("cursor");
  cursor.max = cursor.value = events.length;
  cursor.value = events.length;
  let report;
  const reviews=new Map();
  const id = a => JSON.stringify([a.rule,a.entity,a.start]);
  function updateQueue(){
    const counts={};
    const steps=el("handoff");
    steps.replaceChildren();
    for(const f of findings||[]){
      const review=reviews.get(id(f));
      if(review)steps.append(node("li",f.rule+" / "+(review.owner||"Unassigned")+" / "+review.status));
    }
    if(!steps.children.length)steps.append(node("li","No reviews yet. Open a finding below."));
    for(const v of reviews.values())counts[v.status]=(counts[v.status]||0)+1;
    el("queue").textContent=Object.entries(counts).map(([k,v])=>k+" "+v).join("  /  ") || "Select a finding to start";
  }
  let timer, selected, findings, origin, visible, minutes = 5, limits = {};
  function control(label, value, min, max, update) {
    const wrap = node("label",label);
    wrap.className = "row";
    const input = document.createElement("input");
    Object.assign(input, {type:"number", min, max, defaultValue:value, value});
    input.onchange = () => {
      input.value = Math.max(min, Math.min(max, Math.round(+input.value || value)));
      update(+input.value);
      render();
    };
    wrap.append(input);
    el("settings").append(wrap);
  }
  control("Rolling window (minutes)",5,1,60,n=>minutes=n);
  for (const [name,,,,value] of rules)
    control(name,value,name==="Session IP changes"?2:1,100,n=>limits[name]=n);

  el("query").oninput=el("priority").onchange=()=>{selected=null;render()};
  el("walk").onclick=()=>{
    el("exercise").value="Identity to export";
    el("exercise").onchange();
    el("play").click();
  };
  function render() {
    const step=+cursor.value;
    el("chapter").textContent=origin==="Synthetic · Identity to export" ?
      (step<4 ? step+" of 4 MFA prompts observed. Watch for repeated requests." :
       step===4 ? "Four prompts triggered an alert. Did the user initiate them?" :
       step===5 ? "Sign-in succeeded. Check the account and device." :
       step===6 ? "A role changed. Verify who approved it." :
       "12,000 records exported. Open the sign-in finding and review the sequence before exporting a report.") :
       "Follow seven events from MFA prompts to a bulk export.";
    const dedup=el("dedup").checked, varied=el("varied").checked;
    const batch=prepareEvents(events.slice(0,+cursor.value),dedup);
    visible=batch.events;
    const removed=dedup?batch.repeats:0;
    el("quality").textContent=visible.length+" analyzed · "+batch.repeats+" identical repeats · "+removed+" excluded · 404 path minimum "+(varied?2:1);
    const exercise=origin==="Synthetic · Failed sign-ins to export";
    const chain=exercise && chainPreview(visible,limits["Success after failures"]??3);
    el("chain").hidden=!exercise;
    el("chain").textContent=chain ?
      "Critical correlation · Three failed sign-ins, one successful sign-in and an export of 800 records. Review within "+targets.Critical+" minutes. Confirm the session and export approval. Separate from the core findings." :
      "Operations Console preview · Watch for failures, a successful sign-in and an export on the same account. Each stage has a five-minute window.";
    findings = analyze(visible,rules,minutes,limits,varied);
    for(const a of findings)a.technique=attack[a.rule]||"";
    if(origin==="Synthetic · Identity to export")
      findings.push(...identityPreview(visible,policy,minutes));
    if(origin==="Synthetic · HTTP response patterns"){
      el("chain").hidden=false;
      el("chain").textContent="Operations Console preview · Three 60-second checks supplement the core rules. Rules that match identical rate-limit evidence share one finding. Inspect the 405 responses before the successful POST.";
      for(const alert of httpAlerts){
        const hits=alert.evidence_ids.map(i=>visible[i]);
        if(!hits.every(Boolean))continue;
        const overlap=alert.rule==="Repeated HTTP rate limits" ?
          findings.findIndex(a=>a.rule==="Rate limits" && a.hits.length===hits.length &&
            a.hits.every((row,i)=>row===hits[i])):-1;
        if(overlap>=0)findings.splice(overlap,1);
        findings.push({...alert,hits,start:hits[0].timestamp,end:hits.at(-1).timestamp,
          score:alert.threshold,risk:40,advice:alert.reason+(overlap>=0?" The core Rate limits rule matched these same requests.":""),technique:""});
      }
    }
    const preview=()=>{
      const names=[...rules,...Object.values(policy)].map(r=>r[0]).concat(httpAlerts.map(a=>a.rule));
      const counts={high:0,medium:0,low:0,categories:[]};
      for(const f of findings) counts[f.priority.toLowerCase()]++;
      if(el("shareRules").checked)
        counts.categories=[...new Set(findings.map(f=>names.indexOf(f.rule)+1))].sort((a,b)=>a-b);
      el("payload").textContent=JSON.stringify(counts);
      if(el("share").disabled)el("receipt").textContent="Simulated team view · "+el("payload").textContent;
    };
    el("shareRules").onchange=preview;
    el("share").onclick=()=>{
      el("share").disabled=el("shareRules").disabled=true;
      el("forget").disabled=false;
      preview();
    };
    el("forget").onclick=()=>{
      el("share").disabled=el("shareRules").disabled=el("shareRules").checked=false;
      el("forget").disabled=true;
      el("receipt").textContent="Sharing off · Simulated copy removed.";
      preview();
    };
    preview();
    el("high").textContent=findings.filter(a=>a.priority==="High").length+" high priority";
    el("peakRisk").textContent="Peak risk "+findings.reduce((v,a)=>Math.max(v,a.risk),0)+" / 100";
    el("interval").textContent=el("window").textContent=minutes+" min window";
    el("stats").textContent = Math.min(+cursor.value,events.length)+" / "+events.length+" events · "+findings.length+" findings";
    const counts = [new Set(visible.filter(e=>e.ip!=="This browser").map(e=>e.ip)).size,
      visible.filter(e=>e.status>=400&&e.status<500).length,
      visible.filter(e=>e.status>=500).length,findings.length];
    if(visible[0]?.ip==="This browser") counts[0]="—";
    ["sources","clients","servers","count"].forEach((key,i)=>el(key).textContent=counts[i]);
    const bins=new Map();
    for(const e of visible){
      const key=clock(e.timestamp).slice(0,16);
      if(!bins.has(key)) bins.set(key,[0,0]);
      const bucket=bins.get(key);
      bucket[0]++;
      if(e.status>=400) bucket[1]++;
    }
    const peak=Math.max(1,...Array.from(bins.values(),v=>v[0]));
    el("chart").replaceChildren(...Array.from(bins,([time,[n,errors]])=>{
      const bar=node("i",""), part=node("b","");
      bar.style.height=100*n/peak+"%";
      if(bins.size<=8) bar.dataset.total=n;
      part.style.height=100*errors/n+"%";
      bar.title=time+" UTC · "+n+" events · "+errors+" HTTP errors";
      bar.setAttribute("aria-label",bar.title);
      bar.setAttribute("role","img");
      bar.append(part);
      return bar;
    }));
    const times=[...bins.keys()];
    el("axis").replaceChildren(...(times.length?[times[0],"Peak "+peak+" / min",times.at(-1)]:[]).map(t=>node("div",t)));
    const priority=el("priority").value, query=el("query").value.trim().toLowerCase();
    const matches=findings.filter(a=>(priority==="All"||a.priority===priority) &&
      (a.rule+" "+a.entity).toLowerCase().includes(query));
    el("matches").textContent="Showing "+matches.length+" of "+findings.length+" findings";
    const chosen = matches.find(a=>id(a)===selected) || matches[0];
    el("review").replaceChildren(...matches.map(a=>new Option(a.rule+" / "+a.entity,id(a),false,a===chosen)));
    el("review").disabled=!chosen;
    el("review").onchange=()=>{selected=el("review").value;render()};
    el("list").replaceChildren(...matches.map(a=>{
      const status=reviews.get(id(a))?.status;
      const btn = node("button",a.rule);
      const priority = node("b",a.priority+" · "+a.risk);
      priority.className = a.priority;
      btn.prepend(priority);
      btn.append(node("span",a.entity+" · "+a.events+" events"+(status?" · "+status:"")));
      btn.setAttribute("aria-pressed",String(a===chosen));
      btn.onclick = () => { selected=id(a); render(); };
      return btn;
    }));
    const filtered=findings.length>0;
    if(!chosen){
      const blank=node("div","");
      blank.className="emptyFindings";
      blank.append(node("strong",filtered?"No matches":"No findings yet"),
        node("p",filtered?"Try a different priority or remove the search text.":
          "Check the visible events and rule thresholds. A quiet window alone cannot confirm safety."));
      const clear=node("button",filtered?"Clear filters":"Review all events");
      clear.onclick=()=>{
        if(filtered){
          el("query").value="";
          el("priority").value="All";
          el("query").focus();
        }else{
          stop();
          el("all").checked=true;
          el("rows").closest(".scroll").focus();
        }
        render();
      };
      blank.append(clear);
      el("list").append(blank);
    }
    el("badge").textContent = chosen ? chosen.priority.toUpperCase()+" PRIORITY" : "OBSERVING";
    el("title").textContent = chosen ? chosen.rule+" · "+chosen.entity : filtered?"No matching finding":"No finding selected";
    el("summary").textContent = chosen ?
      clock(chosen.start)+" – "+clock(chosen.end)+" UTC · Score "+chosen.score+" / threshold "+chosen.threshold+
      " · "+new Set(chosen.hits.map(x=>x.ip)).size+" source IP(s)" : filtered?"Clear filters to see the other findings.":"No rule has matched the events shown.";
    el("advice").textContent = chosen ? chosen.advice : "Move the slider or adjust the detection settings.";
    const urgent=findings.filter(a=>["High","Critical"].includes(a.priority)).length;
    el("impact").textContent=visible.length+" events reviewed. "+findings.length+" findings, "+urgent+
      " high or critical. "+(chosen?"Selected finding: "+chosen.rule+". Confirm the activity before escalating.":"No finding selected. Check filters and coverage.");
    el("nextStep").textContent=chosen?chosen.advice:"Review the time range and active filters.";
    el("evidence").disabled=!chosen;
    let rows = visible;
    if (chosen) {
      const nearby = visible.filter(e=>Date.parse(e.timestamp)>=Date.parse(chosen.start)-minutes*60000 &&
        Date.parse(e.timestamp)<=Date.parse(chosen.end)+minutes*60000);
      const direct = nearby.filter(e=>e[chosen.group]===chosen.entity);
      const accounts=new Set(direct.map(e=>e.account).filter(Boolean));
      const sessions=new Set(direct.map(e=>e.session_id).filter(Boolean));
      rows=nearby.filter(e=>e[chosen.group]===chosen.entity||accounts.has(e.account)||sessions.has(e.session_id));
    }
    const clean = a => {
      const {hits,advice,...fields}=a;
      return {...fields,next_check:advice,ips:new Set(hits.map(e=>e.ip)).size,
        paths:new Set(hits.map(e=>e.url).filter(Boolean)).size,
        sources:[...new Set(hits.map(e=>e.source))].sort().join(", ")};
    };
    const timeline=chosen?findings.filter(a=>a.entity===chosen.entity && a.group===chosen.group &&
      a.start<=chosen.end && a.end>=chosen.start).map(clean):[];
    el("linked").textContent=chosen?[chosen.confidence||"Indicator",chosen.critical?"Critical asset (+15)":"",
      timeline.length>1?"Overlapping findings · "+timeline.map(a=>a.rule).join(" / "):""].filter(Boolean).join(" · "):"";
    report={timeline,review_target_minutes:chosen?targets[chosen.priority]:null,duplicate_count:batch.repeats,excluded_duplicates:removed,deduplicate:dedup,minimum_404_paths:varied?2:1,generated_utc:new Date().toISOString(),events_analyzed:visible.length,source:origin,window_minutes:minutes,
      thresholds:Object.fromEntries(rules.map(r=>[r[0],limits[r[0]]??r[4]])),
      finding:chosen?clean(chosen):null,context:rows.map(e=>({...e,evidence:chosen?.hits.includes(e)?"Match":"Context"}))};
    el("incident").hidden=!chosen;
    el("risk").textContent=chosen?"Risk "+chosen.risk+" / 100 · Review target "+targets[chosen.priority]+" min":"";
    el("technique").textContent=chosen?.technique?"ATT&CK hypothesis · "+chosen.technique:"";
    if(chosen?.technique){
      const link=node("a",el("technique").textContent);
      link.href="https://attack.mitre.org/techniques/"+chosen.technique.replace(".","/")+"/";
      link.target="_blank"; link.rel="noreferrer noopener";
      el("technique").replaceChildren(link);
    }
    const incident=chosen&&reviews.get(id(chosen))||{status:"Unreviewed",owner:"",notes:""};
    report.incident=incident;
    el("reviewNote").textContent=chosen&&reviews.has(id(chosen))?"Review saved in this tab.":"Changes stay in this tab.";
    for(const [field,key] of [["state","status"],["owner","owner"],["notes","notes"]]){
      const input=el(field);
      input.value=incident[key];
      input.onfocus=stop;
      input.oninput=()=>{
        if(!chosen)return;
        incident[key]=input.value;
        reviews.set(id(chosen),incident);
        el("reviewNote").textContent="Review saved in this tab.";
        updateQueue();
        if(key==="status"){stop();render();}
      };
    }
    updateQueue();
    el("pdf").disabled=el("csv").disabled=!chosen;
    const snapshot=()=>({...report,generated_utc:new Date().toISOString()});
    el("pdf").onclick=()=>save("investigation",casePDF(snapshot()),"pdf");
    el("csv").onclick=()=>save("synthetic-incident",caseCSV(snapshot()),"csv");
    el("exportFindings").disabled=!findings.length;
    el("download").disabled=el("exportContext").disabled=!chosen;
    el("exportFindings").onclick=()=>save("findings",findings.map(a=>({...clean(a),window_minutes:minutes})));
    el("rows").replaceChildren(...(el("all").checked?visible:rows).map(e=>{
      const row = node("tr","");
      if (chosen?.hits.includes(e)) row.className = "hit";
      for (const v of [chosen?.hits.includes(e)?"Match":"Context",clock(e.timestamp),e.source,e.records?e.action+' · '+e.records:e.status||e.action,e.ip,e.account,e.session_id,e.url])
        row.append(node("td",v||"—"));
      return row;
    }));
  }
  function stop() {
    clearInterval(timer);
    timer = null;
    el("play").textContent = +cursor.value===events.length?"Run again":"Play";
  }
  el("play").onclick = () => {
    if (timer) return stop();
    if(events.length<2)return;
    if (+cursor.value===events.length) { cursor.value=1; selected=null; }
    el("play").textContent="Pause";
    render();
    timer=setInterval(()=>{
      cursor.value=Math.min(events.length,+cursor.value+Math.ceil(events.length/100));
      render();
      if (+cursor.value===events.length) stop();
    },origin==="Synthetic · Identity to export" && !el("simulation").hidden ? 1700 : 450);
  };
  el("reset").onclick = () => {
    cursor.value=events.length;
    stop();
    selected=null; minutes=5; limits={};
    el("all").checked=false;
    el("dedup").checked=el("varied").checked=true;
    document.querySelectorAll("#settings input").forEach(x=>x.value=x.defaultValue);
    render();
  };
  cursor.oninput = () => {stop(); render();};
  el("dedup").onchange=el("varied").onchange=el("all").onchange=render;
  el("download").onclick=()=>save("investigation",report);
  el("exportContext").onclick=()=>save("context",report.context);
  function save(name,data,format="json") {
    const link=node("a","");
    const types={pdf:"application/pdf",csv:"text/csv;charset=utf-8",json:"application/json"};
    link.href=URL.createObjectURL(new Blob([format==="json"?JSON.stringify(data,null,2):data],{type:types[format]}));
    link.download=name+"."+format;
    link.click();
    setTimeout(()=>URL.revokeObjectURL(link.href),1000);
  };
  // This page has only generated events. Nothing in the snapshot leaves this tab.
  let manual,day=0;
  const automatic=[];
  const admin=()=>el("backupRole").value==="Administrator";
  function permissions(){
    const locked=!admin();
    el("saveLab").disabled=el("recoveryPoint").disabled=el("restoreLab").disabled=locked;
    el("recoveryPoint").disabled=el("restoreLab").disabled=locked||(!manual&&!automatic.length);
    el("roleHint").textContent=locked?"Viewers can observe the schedule. Only an administrator can create or restore a copy.":
      "Administrator preview · Restore a snapshot to review the saved exercise. This simulation does not enforce real access controls.";
  }
  el("backupRole").onchange=permissions;
  const reviewCount=()=>reviews.size+" review"+(reviews.size===1?"":"s");
  const settings=()=>Array.from(document.querySelectorAll("#settings input"));
  function snapshot(){
    stop();
    return JSON.stringify({events,origin,minutes,limits,selected,reviews:[...reviews],
      exercise:el("exercise").value,position:cursor.value,inputs:settings().map(x=>x.value),
      query:el("query").value,priority:el("priority").value,
      checks:["dedup","varied","all"].map(k=>el(k).checked)});
  }
  function listCopies(selected){
    const options=automatic.map(item=>new Option("Day "+item.day+" · "+item.label,String(item.day)));
    if(manual)options.unshift(new Option("Manual · "+manual.label,"manual"));
    el("recoveryPoint").replaceChildren(...options);
    el("recoveryPoint").value=selected;
    el("scheduleStatus").textContent="Day "+day+" · "+automatic.length+" of 7 automatic copies"+
      (day>7?" · Day "+(day-7)+" rotated out":"");
    permissions();
  }
  el("advanceBackup").onclick=()=>{
    automatic.unshift({day:++day,label:el("exercise").value,data:snapshot()});
    if(automatic.length>7)automatic.pop();
    listCopies(String(day));
    el("backupResult").textContent="Automatic copy saved with "+events.length+" synthetic events and "+reviewCount()+".";
  };
  el("saveLab").onclick=()=>{
    if(!admin())return;
    manual={label:el("exercise").value,data:snapshot()};
    listCopies("manual");
    el("backupResult").textContent="Saved "+manual.label+" · "+events.length+" synthetic events · "+reviewCount()+". Try a different exercise, then restore.";
  };
  el("restoreLab").onclick=()=>{
    const choice=el("recoveryPoint").value;
    const point=choice==="manual"?manual:automatic.find(item=>String(item.day)===choice);
    if(!admin()||!point)return;
    stop();
    const saved=JSON.parse(point.data);
    el("exercise").value=saved.exercise;
    el("exercise").onchange();
    ({events,origin,minutes,limits,selected}=saved);
    cursor.max=events.length;
    cursor.value=saved.position;
    stop();
    settings().forEach((input,i)=>input.value=saved.inputs[i]);
    ["dedup","varied","all"].forEach((k,i)=>el(k).checked=saved.checks[i]);
    el("query").value=saved.query;
    el("priority").value=saved.priority;
    reviews.clear();
    for(const [key,value] of saved.reviews)reviews.set(key,value);
    render();
    el("backupResult").textContent="Restored "+saved.exercise+" · "+events.length+" synthetic events · "+reviewCount()+". Settings and replay position restored.";
  };
  intake(el,events,cases,(rows,label)=>{
    el("query").value=""; el("priority").value="All";
    reviews.clear();
    events=rows;
    origin=label;
    selected=null;
    el("origin").textContent=label+" · UTC";
    cursor.max=Math.max(1,rows.length);
    cursor.value=cursor.max;
    cursor.disabled=el("play").disabled=el("download").disabled=!rows.length;
    stop();
    render();
  });
}
