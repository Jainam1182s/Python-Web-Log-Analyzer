"""Render plain text only. Never interpret evidence or notes as markup."""
from io import BytesIO
from textwrap import wrap

from reportlab.pdfgen.canvas import Canvas


def pdf(report):
    buf = BytesIO()
    doc = Canvas(buf, pagesize=(612, 842))
    doc.setTitle("SOC Lab | Incident review")
    f, case = report["finding"], report["incident"]

    def header():
        doc.setFillColorRGB(.13, .2, .5)
        doc.rect(0, 760, 612, 82, stroke=0, fill=1)
        doc.setFillColorRGB(1, 1, 1)
        doc.setFont("Helvetica-Bold", 18)
        doc.drawString(34, 792, "SOC LAB   /   INVESTIGATION REPORT")
        doc.setFillColorRGB(.1, .13, .22)
        doc.setFont("Courier", 10)
        return 732

    lines = [
        report.get("executive_summary",""),
        f.get("confidence","Indicator")+" | "+f.get("reason","Rolling window"),
        "Evidence SHA-256 "+report.get("evidence_sha256","not supplied"),
        "Analysis snapshot: " + report.get("generated_utc", "UTC"),
        f'Excluded duplicates: {report.get("excluded_duplicates", 0)} | Minimum 404 paths: {report.get("minimum_404_paths", 1)}',
        f'{report["source"]}   /   UTC   /   {report["window_minutes"]} min window',
        f'{f["rule"]}   |   {f["priority"]}   |   Risk {f["risk"]}/100',
        'Entity: ' + f["entity"], 'ATT&CK hypothesis: ' + (f["technique"] or "Unmapped"),
        f'{f["start"]} to {f["end"]}',
        f'Score {f["score"]} / threshold {f["threshold"]}   |   {f["events"]} matching events',
        f'Status: {case["status"]}   |   Owner: {case["owner"] or "Unassigned"}',
        'Notes: ' + (case["notes"] or "None"), 'Next check: ' + f["next_check"],
        f'Evidence (up to 8 of {len(report["context"])} related records)',
    ]
    for row in sorted(report["context"], key=lambda r: r.get("evidence") != "Match")[:8]:
        lines.append(f'{row.get("evidence","Context")}  {row["timestamp"]}  {row["source"]}  {row["status"] or row["action"]}  {row["ip"]}')
    lines.append(report.get("coverage", "Review JSON for full evidence.") +
                 " A finding alone does not confirm compromise.")
    y = header()
    for line in lines:
        for part in wrap(" ".join(line.split()).encode("ascii", "replace").decode(), 87):
            if y < 48:
                doc.showPage()
                y = header()
            doc.drawString(34, y, part)
            y -= 17
    doc.save()
    return buf.getvalue()
