"""Local metadata collector. No network clients, raw messages or account identifiers."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import sys
import subprocess
import time

ROOT = (Path.home()/"AppData"/"Local"/"WebLogAnalyzer"/"Endpoint" if sys.platform=="win32"
        else Path.home()/".local"/"share"/"webloganalyzer"/"endpoint")
CHANNELS = {
    "System": {6008:"Unexpected shutdown", 7045:"Service installed"},
    "Application": {1000:"Application crash", 1001:"Error report"},
    "Security": {4624:"Successful logon",4625:"Failed logon",1102:"Audit log cleared",
                 4720:"Account created",4732:"Local group changed"},
    "Microsoft-Windows-Windows Defender/Operational": {1116:"Threat detected",1117:"Protection action",
                                                        5001:"Real-time protection disabled"},
    "Microsoft-Windows-TaskScheduler/Operational": {106:"Task registered",140:"Task updated"},
}
URGENT = {1102,1116,5001}
SCHEMA = """
CREATE TABLE IF NOT EXISTS sources(name TEXT PRIMARY KEY,cursor INTEGER,checked INTEGER,status TEXT);
CREATE TABLE IF NOT EXISTS activity(channel TEXT,seq INTEGER,at INTEGER,code INTEGER,
 label TEXT,priority TEXT,PRIMARY KEY(channel,seq,at));
CREATE INDEX IF NOT EXISTS recent ON activity(at);
CREATE TABLE IF NOT EXISTS monitor(id INTEGER PRIMARY KEY,checked INTEGER,status TEXT);
"""


def windows(previous):
    # Use the OS event reader. Only projected system properties cross the process boundary.
    exe = Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
    result = subprocess.run([str(exe),"-NoProfile","-NonInteractive","-Command",
                             Path(__file__).with_name("endpoint_reader.ps1").read_text("utf8")],
                            input=json.dumps(previous),text=True,stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL,timeout=45,check=True,
                            creationflags=subprocess.CREATE_NO_WINDOW)
    return json.loads(result.stdout)


def connect(root):
    root.mkdir(parents=True, exist_ok=True,mode=0o700)
    db = sqlite3.connect(root/"activity.db",timeout=10)
    db.executescript(SCHEMA)
    return db


def record(db,name,seq,stamp,code,channels):
    label = channels[name][code]
    priority = "High" if code in URGENT or (name=="Linux journal" and code<=2) else "Info"
    if code==4625:
        count=db.execute("SELECT count(*) FROM activity WHERE code=4625 AND at BETWEEN ? AND ?",
                         (stamp-300,stamp)).fetchone()[0]
        if count>=4:
            priority="Review"
            label="Repeated failed logons on this device"
    inserted=db.execute("INSERT OR IGNORE INTO activity VALUES(?,?,?,?,?,?)",
                        (name,seq,stamp,code,label,priority)).rowcount
    return int(inserted and priority!="Info")


def poll(db,reader=windows,channels=CHANNELS):
    now=int(time.time())
    cursors=dict(db.execute("SELECT name,cursor FROM sources"))
    request=[dict(name=n,ids=list(codes),cursor=cursors.get(n)) for n,codes in channels.items()]
    batches=reader(request)
    alerts=0
    with db:
        for name in channels:
            batch=batches.get(name,{"status":"Unavailable"})
            cursor=cursors.get(name)
            status=batch["status"]
            if status in ("Ready","Gap","Initialized","Backlog"):
                for seq,stamp,code in batch["events"]:
                    alerts+=record(db,name,int(seq),int(stamp),int(code),channels)
                cursor=int(batch["cursor"])
            db.execute("INSERT OR REPLACE INTO sources VALUES(?,?,?,?)",(name,cursor,now,status))
        db.execute("DELETE FROM activity WHERE at<?",(now-7*86400,))
        db.execute("DELETE FROM activity WHERE rowid IN (SELECT rowid FROM activity ORDER BY at DESC LIMIT -1 OFFSET 50000)")
        db.execute("INSERT OR REPLACE INTO monitor VALUES(1,?,'Running')",(now,))
    return alerts


def summary(root=ROOT):
    path=root/"activity.db"
    if not path.is_file():
        return None
    try:
        return read_summary(path)
    except sqlite3.Error:
        return "Local storage unavailable",[],[]


def read_summary(path):
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True)) as db:
        db.row_factory=sqlite3.Row
        last=db.execute("SELECT * FROM monitor").fetchone()
        if not last:
            return None
        state=last["status"]
        if not state.startswith("Stopped") and time.time()-last["checked"]>=120:
            state="No recent heartbeat"
        sources=[dict(r) for r in db.execute("SELECT name,status FROM sources ORDER BY name")]
        if state=="Running" and all(r["status"] in ("Disabled","Unavailable") for r in sources):
            state="No readable sources"
        rows=[dict(r) for r in db.execute("SELECT at,channel,code,label,priority FROM activity ORDER BY at DESC,seq DESC LIMIT 100")]
        for r in rows:
            r["at"]=datetime.fromtimestamp(r["at"],timezone.utc).isoformat()
        return state,sources,rows


def tray():
    import pywintypes
    import win32api
    import win32con as c
    import win32gui as gui
    import win32event
    import threading

    lock=win32event.CreateMutex(None,False,"Local\\WebLogAnalyzerEndpoint")
    if win32api.GetLastError()==183:
        return
    stop=threading.Event()
    pause=threading.Event()
    def menu(hwnd,msg,wparam,lparam):
        if lparam in (c.WM_LBUTTONUP,c.WM_RBUTTONUP):
            popup=gui.CreatePopupMenu()
            gui.AppendMenu(popup,c.MF_STRING,1,"Monitoring status")
            gui.AppendMenu(popup,c.MF_STRING,2,"Resume" if pause.is_set() else "Pause")
            gui.AppendMenu(popup,c.MF_STRING,3,"Stop until next sign-in")
            gui.SetForegroundWindow(hwnd)
            gui.TrackPopupMenu(popup,c.TPM_RIGHTBUTTON,*gui.GetCursorPos(),0,hwnd,None)
            gui.DestroyMenu(popup)
        return 0

    def command(hwnd,msg,wparam,lparam):
        if wparam==1:
            info=summary()
            text="Starting…" if not info else info[0]+"\n"+"\n".join(
                r["name"]+" · "+r["status"] for r in info[1])
            gui.MessageBox(hwnd,text,"Web Log Analyzer · Local monitoring",c.MB_OK)
        elif wparam==2:
            if pause.is_set():
                pause.clear()
            else:
                pause.set()
        elif wparam==3:
            stop.set()
            gui.PostQuitMessage(0)
        return 0

    callback=c.WM_USER+20
    wc=gui.WNDCLASS()
    wc.hInstance=win32api.GetModuleHandle(None)
    wc.lpszClassName="WebLogAnalyzerMonitor"
    wc.lpfnWndProc={callback:menu,c.WM_COMMAND:command}
    atom=gui.RegisterClass(wc)
    hwnd=gui.CreateWindow(atom,wc.lpszClassName,0,0,0,0,0,0,0,wc.hInstance,None)
    icon=gui.LoadIcon(0,c.IDI_INFORMATION)
    # Explorer can still be starting at sign-in. Never collect without a tray icon.
    for attempt in range(6):
        try:
            gui.Shell_NotifyIcon(gui.NIM_ADD,(hwnd,0,gui.NIF_ICON|gui.NIF_MESSAGE|gui.NIF_TIP,
                                              callback,icon,"Web Log Analyzer · Local monitoring"))
            break
        except pywintypes.error as exc:
            if attempt==5:
                with closing(connect(ROOT)) as db, db:
                    db.execute("INSERT OR REPLACE INTO monitor VALUES(1,?,?)",
                               (int(time.time()),"Stopped · tray unavailable ("+str(exc.winerror)+")"))
                return
            time.sleep(2)

    def run():
        with closing(connect(ROOT)) as db:
            while not stop.is_set():
                state="Paused"
                if not pause.is_set():
                    try:
                        if poll(db):
                            gui.Shell_NotifyIcon(gui.NIM_MODIFY,(hwnd,0,gui.NIF_INFO,callback,icon,
                                "Web Log Analyzer","Review recent device activity.",10000,"Web Log Analyzer",1))
                        if stop.wait(15):
                            break
                        continue
                    except Exception as exc:
                        state="Collector error · "+type(exc).__name__
                with db:
                    db.execute("INSERT OR REPLACE INTO monitor VALUES(1,?,?)",(int(time.time()),state))
                    if pause.is_set():
                        db.execute("UPDATE sources SET cursor=NULL,status='Paused'")
                stop.wait(10)
            with db:
                db.execute("INSERT OR REPLACE INTO monitor VALUES(1,?,'Stopped')",(int(time.time()),))
    thread=threading.Thread(target=run)
    thread.start()
    try:
        gui.PumpMessages()
    finally:
        stop.set()
        thread.join()
        gui.Shell_NotifyIcon(gui.NIM_DELETE,(hwnd,0))
        lock.Close()


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=["tray","status","once"])
    args=parser.parse_args()
    if args.action=="tray":
        tray()
    elif args.action=="once":
        with closing(connect(ROOT)) as db:
            poll(db)
    else:
        print(summary())
