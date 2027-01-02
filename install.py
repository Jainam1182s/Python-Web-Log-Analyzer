"""Create an isolated environment from an extracted Web Log Analyzer checkout."""
from pathlib import Path
import subprocess
import sys
import venv


def main():
    root=Path(__file__).resolve().parent
    target=root/".venv"
    if sys.version_info[:2]!=(3,11):
        raise SystemExit("Run this installer with Python 3.11.")
    if target.exists() or target.is_symlink():
        raise SystemExit("Existing .venv preserved. Use its Python to run dashboard.py.")
    venv.create(target,with_pip=True)
    python=target/("Scripts/python.exe" if sys.platform=="win32" else "bin/python")
    for args in (["install","-r","requirements.txt"],["check"]):
        subprocess.run([python,"-m","pip",*args],cwd=root,check=True)
    print(f'Run "{python}" dashboard.py from the project folder.')


if __name__=="__main__":
    main()
