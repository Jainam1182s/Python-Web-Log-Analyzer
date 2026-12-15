"""Render the synthetic fixture only. Never publish uploaded logs."""
from html import escape
from pathlib import Path

from analyzer import detect
from parser import parse_log_file

df = parse_log_file("sample.log")
alerts = detect(df)
page = """<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Access log triage | Incident 01</title>
<style>
body{margin:5vw auto;padding:0 5%;max-width:960px;background:#091522;color:#ecf4fa;font:16px/1.55 system-ui}
small,a{color:#50e4be;letter-spacing:.06em}h1{font-size:clamp(32px,6vw,56px);margin:10px 0}
p{color:#b0c4d7}section,details{background:#112439;border:1px solid #27425c;border-radius:14px;padding:18px;margin:16px 0}
section{display:flex;gap:16px;flex-wrap:wrap;justify-content:space-around}
strong{font-size:28px;display:block}summary{cursor:pointer;font-weight:600}
div{overflow:auto}table{width:100%;text-align:left;font:14px/2 monospace;white-space:nowrap}
td,th{padding:4px 10px;border-bottom:1px solid #294056}th{color:#abc2d8}
.warn{color:#ffbc78}.ok{color:#50e4be}
</style>
<small>SECURITY OPERATIONS &nbsp; / &nbsp; SYNTHETIC CASE 01</small>
<h1>Access log triage</h1>
<p>10 October 2026 &nbsp; / &nbsp; UTC &nbsp; / &nbsp; Apache access log</p>
"""
page += f"""<section><span><strong>{len(df)}</strong>Requests</span>
<span><strong>{df.ip.nunique()}</strong>Source IPs</span>
<span><strong>{sum(df.status >= 400)}</strong>Errors</span>
<span><strong>{len(alerts)}</strong>Findings</span></section>
<h2>Which source needs attention first?</h2>
<p>Expand each finding to inspect all requests from that source, including responses outside the alert window.</p>"""
notes = {
    "Repeated denials": "Prioritize this source. A 200 follows five denials on /login. Check the authentication outcome and session creation records before concluding that access was granted.",
    "Missing paths": "Eight different paths return 404. Compare with recent site changes and known crawlers. A broken link index can produce the same pattern.",
}
for alert in alerts.itertuples():
    page += f"""<details {'open' if alert.rule == 'Repeated denials' else ''}>
    <summary>{alert.rule} &nbsp; / &nbsp; {alert.ip} &nbsp; / &nbsp; {alert.events} matches</summary>
    <p>{notes[alert.rule]}</p><div><table><tr><th>UTC<th>Method<th>Path<th>Status</tr>"""
    for row in df[df.ip == alert.ip].itertuples():
        color = "ok" if row.status < 400 else "warn"
        page += f"<tr><td>{row.timestamp:%H:%M:%S}<td>{escape(row.method)}<td>{escape(row.url)}<td class={color}>{row.status}</tr>"
    page += "</table></div></details>"
page += '<a href="https://github.com/Jainam1182s/Python-Web-Log-Analyzer">View Python source and detection rules on GitHub</a></html>'
Path("index.html").write_text(page, encoding="utf-8")
