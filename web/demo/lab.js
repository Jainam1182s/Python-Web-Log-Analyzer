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
  let step=0;
  function setup(){
    const connected=step===3;
    el("guide").textContent=[
      "1 of 3 · Use the fictional shop as your website.",
      "2 of 3 · In the local app, publish a verification file to prove you control the domain.",
      "3 of 3 · Follow the shop’s synthetic access and identity logs.",
      "Connected · Seven simulated events. Investigate repeated MFA prompts, a role change and a bulk export."
    ][step];
    el("advance").textContent=["Continue","Simulate verification","Start monitoring",""][step];
    el("advance").hidden=connected;
    el("results").hidden=el("replayCase").hidden=!connected;
    el("resetSite").hidden=step===0;
    el("resetSite").textContent=connected?"Disconnect":"Start over";
    el("trust").hidden=!connected;
    if(!connected && el("forget").onclick) el("forget").onclick();
    if(connected) replay();
    else load(original,"Synthetic · preview");
  }
  el("advance").onclick=()=>{step++;setup()};
  el("resetSite").onclick=()=>{step=0;setup()};
  function switchTo(next){
    el("extras").hidden=next!=="simulation";
    for(const id of ["simulation","live","custom"]){
      el(id).hidden=id!==next;
      el(id+"Btn").setAttribute("aria-pressed",String(id===next));
    }
    el("headline").textContent={simulation:"Investigate security events",
      live:"Simulate live monitoring",custom:"Analyze a synthetic sample"}[next];
    if(next!=="live" && el("forget").onclick)el("forget").onclick();
    el("results").hidden=false;
    if(next==="live") setup();
    else if(next==="custom") sample();
    else exercise();
  }
  el("generate").onclick=()=>{exercise();el("play").click()};
  el("exercise").onchange=()=>{el("generate").disabled=!Object.hasOwn(cases,el("exercise").value);exercise()};
  el("sample").onchange=el("mask").onchange=sample;
  el("replayCase").onclick=replay;
  function menu(open){
    el("rail").hidden=!open;
    el("menu").setAttribute("aria-expanded",String(open));
  }
  const narrow=()=>typeof matchMedia==="function" && matchMedia("(max-width:850px)").matches;
  el("menu").onclick=()=>{
    menu(el("rail").hidden);
    if(!el("rail").hidden){
      el("simulationBtn").focus({preventScroll:true});
      el("rail").scrollIntoView({block:"start"});
    }
  };
  if(typeof matchMedia==="function"){
    const compact=matchMedia("(max-width:850px)");
    menu(!compact.matches);
    compact.addEventListener("change",event=>menu(!event.matches));
    document.addEventListener("keydown",event=>{
      if(event.key==="Escape" && narrow() && !el("rail").hidden){
        menu(false);
        el("menu").focus();
      }
    });
  }
  function focusPanel(id){
    if(narrow())menu(false);
    const panel=el(id);
    if(panel.tagName==="DETAILS")panel.open=true;
    panel.tabIndex=-1;
    panel.focus();
    panel.scrollIntoView({block:"start"});
  }
  for(const [btn,id] of Object.entries({alerts:"alertPanel",investigate:"case",reports:"incident",rules:"rulePanel",tour:"tour"})){
    el(btn+"Btn").onclick=()=>{
      if(id!=="tour" && el("results").hidden) return focusPanel("guide");
      focusPanel(id);
    };
  }
  el("jump").onclick=()=>focusPanel("alertPanel");
  el("backupBtn").onclick=()=>{if(el("simulation").hidden)switchTo("simulation");focusPanel("backupLab")};
  el("batchBtn").onclick=()=>{if(el("simulation").hidden)switchTo("simulation");focusPanel("batch")};
  el("privacyBtn").onclick=()=>{if(el("live").hidden)switchTo("live");focusPanel(step===3?"trust":"guide")};
  for(const id of ["simulation","live","custom"])el(id+"Btn").onclick=()=>{switchTo(id);focusPanel("headline")};
  switchTo(["live","custom"].includes(location.hash.slice(1))?location.hash.slice(1):"simulation");
}
