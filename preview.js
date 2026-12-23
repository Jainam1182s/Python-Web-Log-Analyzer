// Browser-only intake. Never send file contents to a server.
function readAccess(text) {
  const result = [];
  let skipped = 0;
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const match = line.length <= 8192 && line.trim().match(
      /^(\S+) \S+ (\S+) \[(\d\d)\/([A-Za-z]{3})\/(\d{4}):(\d\d:\d\d:\d\d) ([+-]\d{4})\] "([A-Z]+) (\/[^ ]*) HTTP\/[\d.]+" ([1-5]\d\d) (?:-|\d+)(?:\s|$)/);
    if (!match) { skipped++; continue; }
    const [,ip,user,day,month,year,clock,offset,method,target,code] = match;
    const parts = ip.split(".");
    const m = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(" ").indexOf(month)+1;
    const date = year+"-"+String(m).padStart(2,"0")+"-"+day;
    const stamp = Date.parse(date+"T"+clock+offset.slice(0,3)+":"+offset.slice(3));
    if (parts.length!==4 || parts.some(v=>!/^(0|[1-9]\d{0,2})$/.test(v)||+v>255) ||
        !Number.isFinite(stamp) || new Date(date).toISOString().slice(0,10)!==date) {
      skipped++; continue;
    }
    result.push({ip,account:user==="-"?"":user,session_id:"",source:"access",action:"request",
      method,url:target.split(/[?#]/)[0],status:+code,timestamp:new Date(stamp).toISOString()});
    if (result.length>500) throw Error("Choose a sample with at most 500 valid requests.");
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
    load(rows.map(e=>({...e,account:"demo-"+ref,session_id:"lab-"+ref,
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
    el("headline").textContent={simulation:"Investigate security events",live:"Monitor shop requests",custom:"Analyze an access log"}[mode];
    el("file").value="";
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
  el("file").onchange=async()=>{
    const file=el("file").files[0], version=++generation;
    load([],"Local file");
    if(!file)return;
    try {
      if(file.size>1024*1024)throw Error("Choose a file of 1 MiB or less.");
      const parsed=readAccess(await file.text());
      if(version!==generation)return;
      load(parsed.rows,"Local file");
      el("message").textContent=parsed.rows.length+" valid requests · "+parsed.skipped+" skipped lines";
    }catch(error){if(version===generation)el("message").textContent=error.message}
  };
  switchTo(["live","custom"].includes(location.hash.slice(1)) ? location.hash.slice(1) : "simulation");
}
