"""Compile the public simulator from synthetic fixtures and rule definitions."""
import json
from pathlib import Path
import pandas as pd

from analyzer import RULES
from parser import parse_log_file


def sample():
    return pd.concat([parse_log_file(p) for p in ("sample.log", "sample.jsonl")],
                     ignore_index=True).sort_values("timestamp", kind="stable")


if __name__ == "__main__":
    payload = json.dumps(dict(rules=RULES, events=json.loads(sample().to_json(
        orient="records", date_format="iso"))), ensure_ascii=True).replace("<", r"\u003c")
    html = Path("demo.html").read_text(encoding="utf8")
    script = Path("demo.js").read_text(encoding="utf8")
    Path("index.html").write_text(html.replace("/*ENGINE*/", script).replace("/*DATA*/", payload),
                                  encoding="utf8")
