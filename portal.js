"use strict";
const el=id=>document.getElementById(id);
const redirect=location.origin+"/";
let token="", config, timer;
const encode=bytes=>btoa(String.fromCharCode(...bytes)).replaceAll("+","-").replaceAll("/","_").replaceAll("=","");
const random=()=>encode(crypto.getRandomValues(new Uint8Array(32)));
const say=text=>el("status").textContent=text;
function protect(fn){
  return async()=>{try{await fn()}catch{say("Could not complete this request. Check your permissions or sign in again.")}};
}
function clearSecret(){
  clearTimeout(timer);
  el("secret").hidden=true;
  el("key").textContent="";
}
function closeSession(){
  token="";
  sessionStorage.removeItem("request");
  clearSecret();
  el("items").replaceChildren();
  el("audit").replaceChildren();
  el("team").hidden=el("logout").hidden=true;
  el("login").hidden=false;
  say("Local session closed. Sign out of your organization separately on a shared device.");
}
async function api(path, method="GET"){
  const res=await fetch("/api/"+path,{method,headers:{Authorization:"Bearer "+token,"X-Confirm":"summaries"},redirect:"error"});
  if(res.status===401) closeSession();
  if(!res.ok) throw Error();
  if(res.status!==204)return res.json();
}
function add(parent,tag,text){
  const child=document.createElement(tag);
  child.textContent=text;
  parent.append(child);
  return child;
}
async function issue(path){
  clearSecret();
  const data=await api(path,"POST");
  el("secret").hidden=false;
  el("key").textContent=data.token;
  timer=setTimeout(clearSecret,60000);
  await refresh();
}
async function refresh(){
  const data=await api("team");
  const owner=data.role==="owner";
  el("owner").hidden=!owner;
  el("team").hidden=el("logout").hidden=false;
  el("login").hidden=true;
  el("audit").replaceChildren();
  if(data.role==="viewer"){
    el("items").replaceChildren();
    say("Viewer · "+data.reporting+" reporting agents · Latest totals");
    const s=data.totals;
    add(el("items"),"p",s.high+" high · "+s.medium+" medium · "+s.low+" low");
    return;
  }
  say(data.role+" · "+data.agents.length+" agents · Latest snapshots");
  el("items").replaceChildren();
  for(const item of data.agents){
    const card=add(el("items"),"article","");
    add(card,"h2","Agent "+item.id.slice(0,8));
    if(item.summary){
      const s=item.summary;
      add(card,"b",s.high+" high · "+s.medium+" medium · "+s.low+" low");
      add(card,"p","Received "+new Date(item.received).toLocaleString());
      for(const id of s.categories)add(card,"div",config.rules[id-1]);
    }else add(card,"p","Waiting for first summary");
    add(card,"p",item.days+" day retention · Credential expires "+new Date(item.expires).toLocaleDateString());
    if(owner){
      add(card,"button","Rotate credential").onclick=protect(async()=>{
        if(confirm("Invalidate this key and pair the device again?"))await issue("agents?rotate="+item.id);
      });
      add(card,"button","Revoke and delete").onclick=protect(async()=>{
        if(!confirm("Remove this device and delete its summaries?"))return;
        clearSecret();
        await api("agents/"+item.id,"DELETE");
        await refresh();
      });
    }
  }
  for(const row of data.audit)add(el("audit"),"p",row.join(" · "));
}
el("issue").onclick=protect(async()=>{
  if(!el("agree").checked)return say("Review the consent checkbox first.");
  el("agree").checked=false;
  await issue("agents?days="+el("days").value);
});
el("refresh").onclick=protect(refresh);
el("logout").onclick=closeSession;
el("hide").onclick=clearSecret;
el("login").onclick=protect(async()=>{
  const verifier=random(),state=random();
  const challenge=encode(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(verifier))));
  sessionStorage.setItem("request",JSON.stringify({state,verifier,created:Date.now()}));
  const url=new URL(config.authorize);
  url.search=new URLSearchParams({client_id:config.client,response_type:"code",redirect_uri:redirect,
    scope:"openid soc.api",acr_values:config.acr,state,code_challenge:challenge,code_challenge_method:"S256"});
  location.assign(url);
});
window.addEventListener("pagehide",()=>{if(token)closeSession()});
protect(async()=>{
  const params=new URLSearchParams(location.search);
  history.replaceState(null,"","/");
  config=await (await fetch("/config")).json();
  if(params.has("error"))throw Error();
  if(!params.has("code"))return;
  const saved=JSON.parse(sessionStorage.getItem("request"));
  sessionStorage.removeItem("request");
  if(!saved||params.get("state")!==saved.state||Date.now()-saved.created>300000)throw Error();
  const res=await fetch(config.token,{method:"POST",redirect:"error",credentials:"omit",
    body:new URLSearchParams({client_id:config.client,grant_type:"authorization_code",code:params.get("code"),
      redirect_uri:redirect,code_verifier:saved.verifier})});
  if(!res.ok)throw Error();
  const result=await res.json();
  token=result.access_token;
  setTimeout(closeSession,Math.min(900,Number(result.expires_in)||300)*1000);
  await refresh();
})();
