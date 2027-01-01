"""Build the synthetic investigation."""
import json
from datetime import datetime, timezone
from pathlib import Path
import pandas as pd

from tools.website import render
from shop import PAGES, page
from scenarios import CASES, generate, identity_case
from behavior import POLICY
from analyzer import RULES
from triage import ATTACK
from response_policy import DEFAULT_TARGETS
from parser import parse_log_file


def sample():
    return pd.concat([parse_log_file(p) for p in ("samples/sample.log", "samples/sample.jsonl")],
                     ignore_index=True).sort_values("timestamp", kind="stable")


def build_pages(folder):
    folder.mkdir(parents=True, exist_ok=True)
    render(folder)
    stamp = datetime(2026, 10, 10, 9, 3, tzinfo=timezone.utc)
    cases = {name: json.loads(generate(name, now=stamp, ref="sample").to_json(orient="records", date_format="iso"))
             for name in CASES}
    cases["Identity to export"] = json.loads(identity_case().to_json(orient="records",date_format="iso"))
    for route in PAGES:
        target = "store.html" if route == "/" else route[1:]
        html = page(route).decode().replace('href="./"', 'href="store.html"')
        html = html.replace('<a href="retired.html">Retired item</a>', '<a href="demo.html">SOC lab</a>')
        html = html.replace("Each page visit makes a real HTTP request. Check the monitoring dashboard for its status.", "Training storefront. Use the SOC lab to measure HTTP responses.")
        (folder / target).write_text(html, encoding="utf8")
    payload = json.dumps(dict(targets=DEFAULT_TARGETS, policy=POLICY, attack=ATTACK, rules=RULES, cases=cases, events=json.loads(sample().to_json(
        orient="records", date_format="iso"))), ensure_ascii=True).replace("<", r"\u003c")
    html = Path("web/demo/demo.html").read_text(encoding="utf8")
    mast = Path("web/shared/mast.html").read_text(encoding="utf8").replace("<em>MODE</em>", "")
    mast = mast.replace("https://github.com/Jainam1182s/Python-Web-Log-Analyzer", "index.html").replace(' target="_blank"', "")
    mast = mast.rstrip().removesuffix("</div>") + Path("web/demo/theme.html").read_text(encoding="utf8") + "</div>"
    html = html.replace("<!--MAST-->", mast)
    style = Path("web/shared/soc.css").read_text(encoding="utf8")
    html = html.replace("/*SOC*/", style)
    script = Path("web/demo/desk.js").read_text(encoding="utf8") + "\n" + Path("web/demo/lab.js").read_text(encoding="utf8") + "\n" + Path("web/demo/demo.js").read_text(encoding="utf8")
    (folder / "demo.html").write_text(html.replace("/*ENGINE*/", script).replace("/*DATA*/", payload),
                                  encoding="utf8")


if __name__ == "__main__":
    build_pages(Path("public-build"))
