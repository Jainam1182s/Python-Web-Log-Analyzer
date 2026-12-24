// Browser-only intake. Never send file contents to a server.
function readAccess(text) {
  const lines=text.split(/\r?\n/);
  if(lines.at(-1)==="")lines.pop();
  if(text.includes("\0") || lines.length>5000)throw Error("Demo limit is 5,000 plain text lines. Run the local project for larger logs.");
  const result = [];
  let skipped = 0;
  for (const line of lines) {
    if (!line.trim()) continue;
    if(line.length>8192 || line.includes("\0")){skipped++;continue;}
    if(line.trimStart().startsWith("{")){
      let row;
      try{row=jsonEvent(line)}catch{}
      if(row)result.push(row);else skipped++;
      if(result.length>1000)throw Error("Limit the file to 1,000 events.");
      continue;
    }
    const match = line.length <= 8192 && line.trim().match(
      /^(\S+) \S+ (\S+) \[(\d\d)\/([A-Za-z]{3})\/(\d{4}):(\d\d:\d\d:\d\d) ([+-]\d{4})\] "([A-Z]+) (\/[^ ]*) (HTTP\/[\d.]+)" ([1-5]\d\d) (-|\d+)(?:\s|$)/);
    if (!match) { skipped++; continue; }
    const [,ip,user,day,month,year,clock,offset,method,target,protocol,code,size] = match;
    const parts = ip.split(".");
    const m = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(" ").indexOf(month)+1;
    const date = year+"-"+String(m).padStart(2,"0")+"-"+day;
    const stamp = Date.parse(date+"T"+clock+offset.slice(0,3)+":"+offset.slice(3));
    if (user.length>128 || method.length>24 || target.length>4096 || /[\x00-\x1f]/.test(target) || parts.length!==4 || parts.some(v=>!/^(0|[1-9]\d{0,2})$/.test(v)||+v>255) ||
        !Number.isFinite(stamp) || new Date(date).toISOString().slice(0,10)!==date) {
      skipped++; continue;
    }
    result.push({ip,account:user==="-"?"":user,session_id:"",source:"access",action:"request",
      method,protocol,size:size==="-"?0:Number(size),url:target.split(/[?#]/)[0],status:+code,timestamp:new Date(stamp).toISOString()});
    if (result.length>1000) throw Error("Choose a sample with at most 1,000 valid events.");
  }
  return {rows:result.sort((a,b)=>a.timestamp.localeCompare(b.timestamp)),skipped};
}

function intake(el, original, cases, load) {
  let mode, live=[], generation=0;
  const exercises={"Mixed sample":original,"Access sample":original.filter(e=>e.source==="access"),...cases};
  for(const name of Object.keys(exercises)) el("exercise").add(new Option(name,name));
  function exercise() {
    const name=el("exercise").value;
    const rows=exercises[name];
    if(!Object.hasOwn(cases,name)) return load(rows,"Synthetic · "+name);
    const ref=String(Math.floor(Math.random()*1000000)).padStart(6,"0");
    const delta=Date.now()-Date.parse(rows[rows.length-1].timestamp);
    load(rows.map(e=>({...e,account:"demo-"+ref+(name==="Cross-account review"?e.account.slice(-2):""),session_id:"lab-"+ref,
      timestamp:new Date(Date.parse(e.timestamp)+delta).toISOString()})), "Synthetic · "+name);
  }
  el("generate").onclick=()=>{
    exercise();
    el("play").click();
  };

  function switchTo(next) {
    generation++;
    mode=next;
    for(const id of ["simulation","live","custom"]) {
      el(id).hidden=id!==mode;
      el(id+"Btn").setAttribute("aria-pressed",String(id===mode));
    }
    el("headline").textContent={simulation:"Investigate security events",live:"Monitor shop requests",custom:"Analyze a sample log"}[mode];
    el("file").value="";
    el("analyzeFile").disabled=true;
    el("message").textContent="";
    el("visit").disabled=false;
    if(mode==="simulation") exercise();
    if(mode==="live") load(live,"Live · this tab");
    if(mode==="custom") load([],"Local file");
  }
  for(const id of ["simulation","live","custom"]) el(id+"Btn").onclick=()=>switchTo(id);
  el("exercise").onchange=()=>{
    el("generate").disabled=!Object.hasOwn(cases,el("exercise").value);
    exercise();
  };
  el("clear").onclick=()=>{live=[];switchTo("live")};
  el("mask").onchange=()=>switchTo("custom");
  el("forget").onclick=()=>switchTo("custom");
  el("visit").onclick=async()=>{
    const path=el("product").value, version=generation;
    if(!["store.html","journal.html","pen.html","cart.html"].includes(path))return;
    el("visit").disabled=true;
    try {
      const response=await fetch("./"+path,{cache:"no-store",credentials:"omit",redirect:"error"});
      if(version!==generation)return;
      live.push({source:"access",timestamp:new Date().toISOString(),ip:"This browser",
        action:"request",method:"GET",url:"/"+path,status:response.status,account:"",session_id:""});
      live=live.slice(-100);
      load(live,"Live · this tab");
      el("message").textContent="GET /"+path+" returned HTTP "+response.status+".";
    } catch {
      if(version===generation)el("message").textContent="Request failed. Check your connection and try again.";
    } finally {if(version===generation)el("visit").disabled=false;}
  };
  el("file").onchange=()=>{
    generation++;
    load([],"Local file");
    el("message").textContent="";
    el("analyzeFile").disabled=!el("file").files.length;
  };
  el("analyzeFile").onclick=async()=>{
    const file=el("file").files[0], version=++generation;
    load([],"Local file");
    if(!file)return;
    try {
      if(!/\.(log|txt|jsonl)$/i.test(file.name)||file.size>1024*1024)throw Error("Choose a .log, .txt or .jsonl file up to 1 MiB.");
      const raw=new TextDecoder("utf-8",{fatal:true}).decode(await file.arrayBuffer());
      const parsed=readAccess(raw);
      if(version!==generation)return;
      load(el("mask").checked?aliases(parsed.rows):parsed.rows,el("mask").checked?"Masked file":"Unmasked file");
      el("message").textContent=parsed.rows.length+" valid events · "+parsed.skipped+" skipped lines";
    }catch(error){if(version===generation)el("message").textContent=error.message}
  };
  switchTo(["live","custom"].includes(location.hash.slice(1)) ? location.hash.slice(1) : "simulation");
}
