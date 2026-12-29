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

function caseCSV(report){
  const {finding:f,incident:c}=report;
  const meta={dataset:"Synthetic training",scenario:report.source,rule:f.rule,priority:f.priority,
    entity:f.entity,review_status:c.status,owner:c.owner,notes:c.notes,generated_utc:report.generated_utc};
  const fields=["evidence","timestamp","source","account","session_id","ip","action","resource","status","url"];
  const quote=value=>{
    let s=String(value??"");
    if(/^\s*[=+@-]/.test(s))s="'"+s;
    return '"'+s.replaceAll('"','""')+'"';
  };
  const rows=report.context.slice().sort((a,b)=>Date.parse(a.timestamp)-Date.parse(b.timestamp));
  return "\uFEFF"+[[...Object.keys(meta),...fields],...rows.map(r=>[
    ...Object.values(meta),...fields.map(k=>r[k])])].map(row=>row.map(quote).join(",")).join("\r\n")+"\r\n";
}
