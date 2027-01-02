"""Assemble an isolated, relocatable desktop build from a clean runtime and wheels."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def assemble(runtime, deps, output):
    target = output / "WebLogAnalyzer"
    target.mkdir(parents=True, exist_ok=False)
    shutil.copytree(runtime, target/"python", symlinks=os.name!="nt")
    shutil.copytree(deps, target/"vendor", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    # Mirror only approved runtime files, never a user's project directory.
    for line in (ROOT/".dockerignore").read_text().splitlines():
        if not line.startswith("!") or line.startswith("!tests/"):
            continue
        for src in ROOT.glob(line[1:]):
            if src.is_symlink() or not src.is_file():
                raise ValueError(src)
            dest = target/src.relative_to(ROOT)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
    for name in ["dashboard.py", ".streamlit/config.toml", "SECURITY.md", "docs/ACCESS.md", "tools/windows_monitor.py"]:
        (target/name).parent.mkdir(exist_ok=True)
        shutil.copyfile(ROOT/name,target/name)
    shutil.copyfile(ROOT/"tools/desktop.py",target/"start.py")
    if os.name=="nt":
        (target/"Start.cmd").write_text('@echo off\ncd /d "%~dp0"\n"python\\python.exe" -I -B start.py\nif errorlevel 1 pause\n')
        for label,command in (("Enable","enable"),("Disable","remove")):
            (target/(label+" local monitoring.cmd")).write_text(
                '@echo off\ncd /d "%~dp0"\n"python\\python.exe" -I -B start.py --startup '+command+'\npause\n')
        python = target/"python/python.exe"
    else:
        launcher = target/"Start.command"
        launcher.write_text('#!/bin/sh\ncd "$(dirname "$0")" || exit 1\nexec ./python/bin/python3 -I -B start.py\n')
        launcher.chmod(0o755)
        python = target/"python/bin/python3"
    # Run outside the source tree with a fresh home. Keep generated data out of archives.
    with tempfile.TemporaryDirectory() as tmp:
        env = {k:v for k,v in os.environ.items() if not k.startswith(("WLA_", "SOC_", "PORTAL_", "STREAMLIT_"))}
        env.update(HOME=tmp,USERPROFILE=tmp)
        subprocess.run([python,"-I","-B","start.py","--check"],cwd=target,env=env,check=True)
    if (target/"data").exists() or any(target.rglob("*.sqlite3")):
        raise ValueError("Unexpected data in package")
    (target/"BUILD.txt").write_text(subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True))
    archive = shutil.make_archive(str(target),"zip" if os.name=="nt" else "gztar",output,target.name)
    with open(archive,"rb") as stream:
        digest = hashlib.file_digest(stream,"sha256").hexdigest()
    Path(archive+".sha256").write_text(digest+"  "+Path(archive).name+"\n")
    print(archive, digest)


if __name__=="__main__":
    args=argparse.ArgumentParser()
    for name in ("runtime","deps","output"):
        args.add_argument(name,type=Path)
    options=args.parse_args()
    assemble(options.runtime.resolve(),options.deps.resolve(),options.output.resolve())
