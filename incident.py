"""Link related alerts and keep analyst decisions separate from detection evidence."""
import csv
import hashlib
from io import StringIO
import json
import streamlit as st
from case_report import pdf
from storage import backend, review_history


def linked(finding, candidates):
    """A single investigation groups overlapping alerts for the same entity."""
    timeline = []
    for a in candidates:
        if (a["group"]==finding["group"] and a["entity"]==finding["entity"]
                and a["start"]<=finding["end"] and a["end"]>=finding["start"]):
            timeline.append({k:a[k] for k in ("start","end","rule","priority","risk")})
    return sorted(timeline,key=lambda a:(a["start"],a["end"]))


def csv_bytes(rows):
    out = StringIO()
    if rows:
        writer = csv.DictWriter(out,fieldnames=list(rows[0]))
        writer.writeheader()
        for row in rows:
            writer.writerow({k:("'"+v if isinstance(v,str) and v.lstrip().startswith(("=","+","-","@")) else v)
                             for k,v in row.items()})
    return out.getvalue().encode("utf-8-sig")


def enrich(report, timeline):
    f = report["finding"]
    raw = json.dumps(report["context"],sort_keys=True,separators=(",",":")).encode()
    report.update(evidence_sha256=hashlib.sha256(raw).hexdigest(), timeline=timeline,
                  executive_summary=f"{len(timeline)} overlapping finding(s). "
                  f"Highest risk {max((a['risk'] for a in timeline),default=f['risk'])}/100. "
                  f"Decision: {report['incident']['status']}. {f['next_check']}")


def tools(report, timeline, identifier):
    enrich(report,timeline)
    key = hashlib.sha256(identifier.encode()).hexdigest()
    f = report["finding"]
    area = st.session_state.get("area","Operational")
    reports = st.session_state.setdefault("desk-"+area,{}).setdefault("reports",{})
    reports.pop(key,None)
    reports[key] = report
    if len(reports)>20:
        reports.pop(next(iter(reports)))
    with st.expander("Incident timeline and review history"):
        st.write(report["executive_summary"])
        st.caption("Same entity and overlapping time. The evidence export covers the selected finding.")
        st.table(timeline)
        entry = None
        if st.button("Save review",key="save-"+key):
            entry = dict(report["incident"],utc=report["generated_utc"],rule=f["rule"],
                         evidence_sha256=report["evidence_sha256"])
        saved = review_history(key,entry,training=area=="Demonstration")
        st.caption(f"{backend()} · Last 30 saved revisions. False positive decisions support manual tuning.")
        if saved:
            st.table(saved)
    with st.expander("Executive brief and evidence exports"):
        st.download_button("Executive brief",report["executive_summary"],"brief.txt")
        st.download_button("Evidence CSV",csv_bytes(report["context"]),"evidence.csv","text/csv")
        st.caption("SHA-256 of the canonical JSON evidence array")
        st.code(report["evidence_sha256"])
    st.download_button("Download PDF summary",pdf(report),"investigation.pdf","application/pdf")
    st.download_button("Download investigation report",json.dumps(report,indent=2),
                       "investigation.json","application/json")
