"""Explicit per-user startup installation. Only the local metadata collector starts."""
import argparse
from pathlib import Path
import shutil
import sys


def configure(action, packaged=False):
    import win32com.client
    shell=win32com.client.Dispatch("WScript.Shell")
    link=Path(shell.SpecialFolders("Startup"))/"Web Log Analyzer - Local Monitor.lnk"
    folder=Path.home()/"AppData"/"Local"/"WebLogAnalyzer"/"Endpoint"
    target=folder/"ops_endpoint.py"
    interpreter=Path(sys.executable).with_name("pythonw.exe")
    args=f'-I -B "{target}" tray'
    if packaged:
        launcher=Path(__file__).resolve().parents[1]/"start.py"
        args=f'-I -B "{launcher}" --tray'
    if link.exists():
        current=shell.CreateShortcut(str(link))
        if current.Arguments!=args:
            raise SystemExit("Existing shortcut is not managed by this installer.")
    if action=="remove":
        link.unlink(missing_ok=True)
        print("Startup disabled. Stop the tray monitor separately. Saved activity is unchanged.")
        return
    if action=="enable":
        if not interpreter.is_file():
            raise SystemExit("Install Python for Windows first.")
        import win32gui
        folder.mkdir(parents=True,exist_ok=True)
        if not packaged:
            for name in ("ops_endpoint.py","endpoint_reader.ps1"):
                shutil.copyfile(Path(__file__).resolve().parents[1]/name,folder/name)
        shortcut=shell.CreateShortcut(str(link))
        shortcut.TargetPath=str(interpreter)
        shortcut.Arguments=args
        shortcut.Description="Web Log Analyzer · Local Windows event metadata only"
        shortcut.WorkingDirectory=str(folder)
        shortcut.Save()
    if not link.exists():
        raise SystemExit("Startup is not configured.")
    check=shell.CreateShortcut(str(link))
    if not (Path(check.TargetPath).is_file() and check.Arguments==args and (launcher.is_file() if packaged else
            target.is_file() and (folder/"endpoint_reader.ps1").is_file())):
        raise SystemExit("Incomplete startup entry")
    print("Verified current-user startup:",link)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=["enable","remove","check"])
    configure(parser.parse_args().action)
