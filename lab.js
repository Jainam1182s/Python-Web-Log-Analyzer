// Standalone synthetic lab. No upload, server credentials or network requests.
function intake(el, original, cases, load) {
  const exercises={"Mixed sample":original,"Access sample":original.filter(e=>e.source==="access"),...cases};
  for(const name of Object.keys(exercises)) el("exercise").add(new Option(name,name));
  function exercise(){
    const name=el("exercise").value;
    const rows=exercises[name];
    if(!Object.hasOwn(cases,name))return load(rows,"Synthetic · "+name);
    const delta=Date.now()-Date.parse(rows.at(-1).timestamp);
    load(rows.map(e=>({...e,timestamp:new Date(Date.parse(e.timestamp)+delta).toISOString()})),
         "Synthetic · "+name);
  }
  function sample(){
    const rows=el("sample").value==="web" ? original.filter(e=>e.source==="access") : original;
    load(el("mask").checked?aliases(rows):rows,"Synthetic · sample review");
  }
  function replay(){
    load(cases["Identity to export"],"Synthetic · Identity to export");
    el("play").click();
  }
  function switchTo(next){
    for(const id of ["simulation","live","custom"]){
      el(id).hidden=id!==next;
      el(id+"Btn").setAttribute("aria-pressed",String(id===next));
    }
    el("headline").textContent={simulation:"Investigate security events",
      live:"Follow an identity incident",custom:"Analyze a synthetic sample"}[next];
    if(next==="live") replay();
    else if(next==="custom") sample();
    else exercise();
  }
  for(const id of ["simulation","live","custom"])el(id+"Btn").onclick=()=>switchTo(id);
  el("generate").onclick=()=>{exercise();el("play").click()};
  el("exercise").onchange=()=>{el("generate").disabled=!Object.hasOwn(cases,el("exercise").value);exercise()};
  el("sample").onchange=el("mask").onchange=sample;
  el("replayCase").onclick=replay;
  switchTo(["live","custom"].includes(location.hash.slice(1))?location.hash.slice(1):"simulation");
}
