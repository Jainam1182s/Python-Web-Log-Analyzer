// Browser-only processing. Never copy arbitrary fields into the event model.
function jsonEvent(line) {
  const x=JSON.parse(line);
  const actions={auth:["success","failure"],access:["request"],firewall:["deny","allow"],app:["ok","error"]};
  const action=x.action??"request";
  if(typeof x.source!=="string" || !Object.hasOwn(actions,x.source) || !actions[x.source].includes(action)) return null;
  if(typeof x.ip!=="string" || !/^(?:\d{1,3}\.){3}\d{1,3}$/.test(x.ip) ||
     x.ip.split(".").some(n=>String(+n)!==n||+n>255)) return null;
  if(typeof x.timestamp!=="string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(x.timestamp) ||
     new Date(x.timestamp.slice(0,10)).toISOString().slice(0,10)!==x.timestamp.slice(0,10))return null;
  const row={source:x.source,ip:x.ip,action,timestamp:new Date(x.timestamp).toISOString(),status:0,method:"",url:""};
  for(const key of ["account","session_id"]){
    const v=x[key]??"";
    if(typeof v!=="string" || !/^[\w@.+:-]{0,128}$/.test(v))return null;
    row[key]=v==="-"?"":v;
  }
  if(row.source==="auth"&&!row.account)return null;
  if(row.source==="access"){
    if(!Number.isInteger(x.status)||x.status<100||x.status>599||typeof x.url!=="string"||
       !/^\/[^\s]{0,4095}$/.test(x.url))return null;
    row.size=Number.isSafeInteger(x.size)&&x.size>0?x.size:0;
    row.protocol=typeof x.protocol==="string"&&/^HTTP\/[\d.]+$/.test(x.protocol)?x.protocol:"";
    row.status=x.status;row.url=x.url.split(/[?#]/)[0];row.method=x.method??"GET";
    if(typeof row.method!=="string"||!/^[A-Z]{1,24}$/.test(row.method))return null;
  }
  return row;
}

function aliases(rows){
  const fields={ip:"IP",account:"Account",session_id:"Session",url:"/Path"};
  const tables=new Map(Object.keys(fields).map(k=>[k,new Map()]));
  return rows.map(row=>{
    const copy={...row};
    for(const [k,t] of tables)if(row[k]){
      if(!t.has(row[k]))t.set(row[k],fields[k]+"-"+(t.size+1));
      copy[k]=t.get(row[k]);
    }
    return copy;
  });
}

// Single-page, selectable-text PDF. Only hex-encoded text enters the content stream.
function casePDF(report){
  const f=report.finding,c=report.incident;
  const lines=["Analysis snapshot: "+(report.generated_utc||"UTC"),report.source+"  /  UTC  /  "+report.window_minutes+" min window",
    "Excluded duplicates: "+(report.excluded_duplicates||0)+" | Minimum 404 paths: "+(report.minimum_404_paths||1),
    f.rule+"   |   "+f.priority+"   |   Risk "+f.risk+"/100",
    "Entity: "+f.entity,"ATT&CK hypothesis: "+(f.technique||"Unmapped"),
    f.start+" to "+f.end,
    "Score "+f.score+" / threshold "+f.threshold+"   |   "+f.events+" matching events",
    "Status: "+c.status+"   |   Owner: "+(c.owner||"Unassigned"),
    "Notes: "+(c.notes||"None"),"Next check: "+f.next_check,
    "Evidence (matches first, up to 8 of "+report.context.length+" related records)",
    ...report.context.slice().sort((a,b)=>Number(b.evidence==="Match")-Number(a.evidence==="Match")).slice(0,8).map(e=>[e.evidence,e.timestamp,e.source,e.status||e.action,e.ip].join("  ")),
    "Review the JSON for full evidence. A finding alone does not confirm compromise."];
  const text=(s,x,y,size)=>"BT /F1 "+size+" Tf "+x+" "+y+" Td <"+
    Array.from(s.replace(/[^\x20-\x7e]/g,"?"),ch=>ch.charCodeAt(0).toString(16)).join("")+"> Tj ET\n";
  let stream="0.13 0.2 0.5 rg 0 760 612 82 re f\n1 1 1 rg\n"+text("SOC LAB   /   INVESTIGATION REPORT",34,792,19)+"0.1 0.13 0.22 rg\n";
  let y=732;
  for(const line of lines)for(const chunk of String(line).replace(/\s+/g," ").match(/.{1,87}/g)||[]){
    if(y>=50){stream+=text(chunk,34,y,10);y-=16;}
  }
  if(y<50)stream+=text("Preview limited. See JSON for full details.",34,24,10);
  const objects=["<</Type /Catalog /Pages 2 0 R>>","<</Type /Pages /Count 1 /Kids [3 0 R]>>",
    "<</Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] /Resources <</Font <</F1 4 0 R>>>> /Contents 5 0 R>>",
    "<</Type /Font /Subtype /Type1 /BaseFont /Courier>>","<</Length "+stream.length+">>\nstream\n"+stream+"endstream"];
  let pdf="%PDF-1.4\n",xref="xref\n0 6\n0000000000 65535 f \n";
  objects.forEach((o,i)=>{xref+=String(pdf.length).padStart(10,"0")+" 00000 n \n";pdf+=(i+1)+" 0 obj\n"+o+"\nendobj\n"});
  return pdf+xref+"trailer\n<</Size 6 /Root 1 0 R>>\nstartxref\n"+pdf.length+"\n%%EOF\n";
}
