"""Build the synthetic investigation and historical traffic replay."""
import json
from datetime import datetime, timezone
from pathlib import Path
import pandas as pd

from historical import synthetic
from shop import PAGES, page
from scenarios import CASES, generate
from analyzer import RULES
from triage import ATTACK
from parser import parse_log_file


def sample():
    return pd.concat([parse_log_file(p) for p in ("sample.log", "sample.jsonl")],
                     ignore_index=True).sort_values("timestamp", kind="stable")


if __name__ == "__main__":
    stamp = datetime(2026, 10, 10, 9, 3, tzinfo=timezone.utc)
    cases = {name: json.loads(generate(name, now=stamp, ref="sample").to_json(orient="records", date_format="iso"))
             for name in CASES}
    for route in PAGES:
        target = "store.html" if route == "/" else route[1:]
        html = page(route).decode().replace('href="./"', 'href="store.html"')
        html = html.replace('<a href="retired.html">Retired item</a>', '<a href="./">SOC lab</a>')
        html = html.replace("Each page visit makes a real HTTP request. Check the monitoring dashboard for its status.", "Training storefront. Use the SOC lab to measure HTTP responses.")
        Path(target).write_text(html, encoding="utf8")
    payload = json.dumps(dict(attack=ATTACK, rules=RULES, cases=cases, events=json.loads(sample().to_json(
        orient="records", date_format="iso"))), ensure_ascii=True).replace("<", r"\u003c")
    html = Path("demo.html").read_text(encoding="utf8")
    mast = Path("mast.html").read_text(encoding="utf8").replace("MODE", "Demonstration")
    mast = mast.rstrip().removesuffix("</div>") + Path("theme.html").read_text(encoding="utf8") + "</div>"
    html = html.replace("<!--MAST-->", mast)
    style = Path("soc.css").read_text(encoding="utf8")
    html = html.replace("/*SOC*/", style)
    script = Path("desk.js").read_text(encoding="utf8") + "\n" + Path("preview.js").read_text(encoding="utf8") + "\n" + Path("demo.js").read_text(encoding="utf8")
    Path("index.html").write_text(html.replace("/*ENGINE*/", script).replace("/*DATA*/", payload),
                                  encoding="utf8")

    history = Path("history.html").read_text(encoding="utf8")
    data = json.dumps({"synthetic": synthetic()}, ensure_ascii=True, separators=(",", ":"))
    Path("replay.html").write_text(history.replace("<!--MAST-->", mast).replace("/*HISTORY*/", data).replace("/*SOC*/", style), encoding="utf8")
