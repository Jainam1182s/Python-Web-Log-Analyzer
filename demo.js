// Small-fixture implementation. Python parity is checked by test_upgrade.py.
function analyze(events, rules, minutes, limits) {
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
      let bucket = [], best = null;
      for (const e of group) {
        bucket = bucket.filter(x => Date.parse(e.timestamp)-Date.parse(x.timestamp) <= minutes*60000);
        bucket.push(e);
        const sequence = name === "Success after failures";
        if (sequence && e.action !== "success") continue;
        const score = name === "Session IP changes" ? new Set(bucket.map(x=>x.ip)).size :
          bucket.length - Number(sequence);
        if (score >= minimum && (!best || score > best.score)) {
          best = {rule:name, priority, group:key, entity, score, threshold:minimum,
            start:bucket[0].timestamp, end:e.timestamp, events:bucket.length, advice, hits:[...bucket]};
        }
        if (sequence) bucket = [];
      }
      if (best) findings.push(best);
    }
  }
  const rank = {High:0, Medium:1, Low:2};
  return findings.sort((a,b)=>rank[a.priority]-rank[b.priority]);
}

function start({events, rules, cases}) {
  const el = id => document.getElementById(id);
  const node = (tag,text) => {
    const item = document.createElement(tag);
    item.textContent = text;
    return item;
  };
  const clock = stamp => stamp.slice(0,19).replace('T',' ');
  const cursor = el("cursor");
  cursor.max = cursor.value = events.length;
  cursor.value = events.length;
  let report;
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

  function render() {
    visible = events.slice(0,+cursor.value);
    findings = analyze(visible,rules,minutes,limits);
    el("window").textContent = minutes+" min window";
    el("stats").textContent = visible.length+" / "+events.length+" events · "+findings.length+" findings";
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
      part.style.height=100*errors/n+"%";
      bar.title=time+" UTC · "+n+" events · "+errors+" HTTP errors";
      bar.append(part);
      return bar;
    }));
    const times=[...bins.keys()];
    el("axis").replaceChildren(...(times.length?[times[0],"Peak "+peak+" / min",times.at(-1)]:[]).map(t=>node("div",t)));
    const id = a => a.rule+"|"+a.entity;
    const chosen = findings.find(a=>id(a)===selected) || findings[0];
    el("review").replaceChildren(...findings.map(a=>new Option(a.rule+" / "+a.entity,id(a),false,a===chosen)));
    el("review").disabled=!chosen;
    el("review").onchange=()=>{selected=el("review").value;render()};
    el("list").replaceChildren(...findings.map(a=>{
      const btn = node("button",a.rule);
      const priority = node("b",a.priority);
      priority.className = a.priority;
      btn.prepend(priority);
      btn.append(node("span",a.entity+" · "+a.events+" events"));
      btn.setAttribute("aria-pressed",String(a===chosen));
      btn.onclick = () => { selected=id(a); render(); };
      return btn;
    }));
    if (!chosen) el("list").textContent = visible.length ? "No threshold reached." : "Waiting for events.";
    el("badge").textContent = chosen ? chosen.priority.toUpperCase()+" PRIORITY" : "OBSERVING";
    el("title").textContent = chosen ? chosen.rule+" · "+chosen.entity : "Incoming events";
    el("summary").textContent = chosen ?
      clock(chosen.start)+" – "+clock(chosen.end)+" UTC · Score "+chosen.score+" / threshold "+chosen.threshold+
      " · "+new Set(chosen.hits.map(x=>x.ip)).size+" source IP(s)" : "Waiting for a matching window.";
    el("advice").textContent = chosen ? chosen.advice : "Move the slider or adjust the detection settings.";
    let rows = visible;
    if (chosen) {
      const nearby = visible.filter(e=>Date.parse(e.timestamp)>=Date.parse(chosen.start)-minutes*60000 &&
        Date.parse(e.timestamp)<=Date.parse(chosen.end)+minutes*60000);
      const direct = nearby.filter(e=>e[chosen.group]===chosen.entity);
      rows = nearby.filter(e=>direct.includes(e) || direct.some(d=>
        (d.account && e.account===d.account) || (d.session_id && e.session_id===d.session_id)));
    }
    const clean = a => {
      const {hits,advice,...fields}=a;
      return {...fields,next_check:advice,ips:new Set(hits.map(e=>e.ip)).size,
        paths:new Set(hits.map(e=>e.url).filter(Boolean)).size,
        sources:[...new Set(hits.map(e=>e.source))].sort().join(", ")};
    };
    report={source:origin,window_minutes:minutes,
      thresholds:Object.fromEntries(rules.map(r=>[r[0],limits[r[0]]??r[4]])),
      finding:chosen?clean(chosen):null,context:rows};
    el("download").disabled=el("exportContext").disabled=el("exportFindings").disabled=!chosen;
    el("exportFindings").onclick=()=>save("findings",findings.map(a=>({...clean(a),window_minutes:minutes})));
    el("rows").replaceChildren(...(el("all").checked?visible:rows).map(e=>{
      const row = node("tr","");
      if (chosen?.hits.includes(e)) row.className = "hit";
      for (const v of [clock(e.timestamp),e.source,e.status||e.action,e.ip,e.account,e.session_id,e.url])
        row.append(node("td",v||"—"));
      return row;
    }));
  }
  function stop() {
    clearInterval(timer);
    timer = null;
    el("play").textContent = +cursor.value===events.length?"Replay":"Play";
  }
  el("play").onclick = () => {
    if (timer) return stop();
    if (+cursor.value===events.length) { cursor.value=1; selected=null; }
    el("play").textContent="Pause";
    render();
    timer=setInterval(()=>{
      cursor.value=+cursor.value+1;
      render();
      if (+cursor.value===events.length) stop();
    },450);
  };
  el("reset").onclick = () => {
    cursor.value=events.length;
    stop();
    selected=null; minutes=5; limits={};
    el("all").checked=false;
    document.querySelectorAll("#settings input").forEach(x=>x.value=x.defaultValue);
    render();
  };
  cursor.oninput = () => {stop(); render();};
  el("all").onchange = render;
  el("download").onclick=()=>save("investigation",report);
  el("exportContext").onclick=()=>save("context",report.context);
  function save(name,data) {
    const link=node("a","");
    link.href=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:"application/json"}));
    link.download=name+".json";
    link.click();
    setTimeout(()=>URL.revokeObjectURL(link.href),1000);
  };
  intake(el,events,cases,(rows,label)=>{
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
