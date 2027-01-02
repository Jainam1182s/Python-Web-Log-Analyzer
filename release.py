"""Test and package an allowlisted public site. Run from the project root."""
import argparse
import ast
from fnmatch import fnmatchcase
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

PAGES = ("index.html", "demo.html", "docs.html", "about.html", "security.html", "download.html",
         "404.html", "site.css", "shield.svg", "robots.txt", "sitemap.xml")
FIXTURES = {
    "samples/sample.log": "b703c04e11cae9b00756bc47a91d74719f151ae3",
    "samples/sample.jsonl": "af933f94cd0b273bebf4f3d42b7ad79b7d207f73",
}


def check_site(folder):
    files = {f.name for f in folder.iterdir()}
    if files != set(PAGES):
        raise ValueError("Unexpected public files")
    for name in PAGES:
        page = (folder / name).read_text("utf8")
        if any(s in page.lower() for s in ("nasa", "opencitations", "charles university", "polish online",
                                          "traffic.json", "replay.html", "historical replay", "/*engine*/", "/*data*/")):
            raise ValueError(f"Unexpected archive reference or incomplete build in {name}")
    home = (folder / "index.html").read_text("utf8")
    if 'href="demo.html"' not in home or "<script" in home or "/*DATA*/" in home:
        raise ValueError("Homepage must link to the separate demo")
    index = (folder / "demo.html").read_text("utf8")
    if "HTTP response patterns" not in index or 'id="http"' not in index:
        raise ValueError("Missing synthetic HTTP exercise")
    if not all(marker in index for marker in ('id="saveLab"', 'id="restoreLab"', 'el("restoreLab").onclick')):
        raise ValueError("Missing synthetic recovery exercise")
    if any(marker in index for marker in ('type="file"', 'fetch(', 'arrayBuffer(', 'XMLHttpRequest')) or "Synthetic data only" not in index:
        raise ValueError("Public site must be synthetic only")
    if not all(marker in index for marker in ('id="walk"', 'id="query"', 'id="priority"', 'id="perspective"', 'Simulated data')):
        raise ValueError("Missing demonstration workspace controls")
    if 'id="csv"' not in index or "function caseCSV" not in index or 'id="pdf"' not in index or "function casePDF" not in index or "function intake" not in index:
        raise ValueError("Missing investigation tools")


def run(*args, cwd=None):
    subprocess.run(args, cwd=cwd, check=True)


def check_runtime_files():
    """Check project imports against this repository's deny-by-default build context."""
    patterns = [line[1:] for line in Path(".dockerignore").read_text().splitlines()
                if line.startswith("!")]
    modules = {p.stem: p for p in Path(".").glob("*.py")}
    for path in modules.values():
        if not any(fnmatchcase(path.name, pattern) for pattern in patterns):
            continue
        for node in ast.walk(ast.parse(path.read_text("utf8"))):
            if isinstance(node, ast.Import):
                imports = [item.name for item in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                imports = [node.module]
            else:
                continue
            for name in imports:
                target = modules.get(name.split(".")[0])
                if target and not any(fnmatchcase(target.name, p) for p in patterns):
                    raise ValueError(f"Docker build excludes {target} imported by {path}")


def build(folder):
    check_runtime_files()
    if not shutil.which("node"):
        raise RuntimeError("Node.js is required for parity tests")
    for path, expected in FIXTURES.items():
        actual = subprocess.check_output(["git", "hash-object", "--path="+path, path], text=True).strip()
        if actual != expected:
            raise ValueError(f"Review changes to synthetic fixture {path} before release")
    run(sys.executable, "-m", "unittest", "discover")
    from tools.build_demo import build_pages
    build_pages(folder)
    check_site(folder)


def publish(folder):
    remote = subprocess.check_output(["git", "remote", "get-url", "origin"], text=True).strip()
    with tempfile.TemporaryDirectory() as tmp:
        run("git", "clone", "--single-branch", "--branch", "gh-pages", remote, tmp)
        if any(f.name not in (*PAGES, ".git") for f in Path(tmp).iterdir()):
            raise RuntimeError("Review unexpected Pages files before publishing")
        for name in PAGES:
            target = Path(tmp) / name
            if target.is_symlink():
                raise RuntimeError("Refusing symlink in Pages output")
            shutil.copyfile(folder / name, target)
        run("git", "add", "--", *PAGES, cwd=tmp)
        if subprocess.check_output(["git", "diff", "--cached", "--name-only"], cwd=tmp):
            run("git", "commit", "-m", "Publish verified SOC dashboard", cwd=tmp)
            run("git", "push", "origin", "HEAD:gh-pages", cwd=tmp)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--publish", action="store_true", help="Push verified HTML to origin/gh-pages")
    args = parser.parse_args()
    out = Path("public-build")
    build(out)
    if args.publish:
        publish(out)
