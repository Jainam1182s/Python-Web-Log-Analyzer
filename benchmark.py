"""Reproducible local SQLite scan. Each size gets its own process and temporary files."""
import argparse
import json
from pathlib import Path
import platform
import sqlite3
import subprocess
import sys
import tempfile
import time


def peak_mib():
    if sys.platform == "win32":
        import ctypes as c
        from ctypes import wintypes as w

        class Counters(c.Structure):
            _fields_ = [("cb", w.DWORD), ("faults", w.DWORD), ("peak", c.c_size_t),
                        ("remaining", c.c_size_t * 7)]

        stats = Counters()
        stats.cb = c.sizeof(stats)
        get_info = c.windll.psapi.GetProcessMemoryInfo
        get_info.argtypes = [w.HANDLE, c.POINTER(Counters), w.DWORD]
        if not get_info(c.windll.kernel32.GetCurrentProcess(), c.byref(stats), stats.cb):
            raise c.WinError()
        return stats.peak / 2**20
    import resource
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return rss / (2**20 if sys.platform == "darwin" else 1024)


def measure(count):
    import large
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        path = folder / "traffic.jsonl"
        large.synthetic(path, count)
        start = time.perf_counter()
        database, stats = large.analyze(path, folder, demo=True)
        elapsed = time.perf_counter() - start
        peak = peak_mib()
        expected = dict(valid=count, rejected=2, excluded_duplicates=1, findings=2)
        for field, value in expected.items():
            if stats[field] != value:
                raise RuntimeError(f"{field}: expected {value}, got {stats[field]}")
        return dict(events=count, seconds=round(elapsed, 3), events_per_second=round(count/elapsed),
                    peak_mib=round(peak, 1), database_mib=round(database.stat().st_size / 2**20, 1))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    sizes = (10000, 100000, 1000000)
    parser.add_argument("--size", type=int, choices=sizes, help="Run one workload")
    args = parser.parse_args()
    if args.size:
        print(json.dumps(measure(args.size)))
    else:
        print(platform.system(), platform.release(), platform.machine(), "Python",
              platform.python_version(), "SQLite", sqlite3.sqlite_version, flush=True)
        for size in sizes:
            subprocess.run([sys.executable, __file__, "--size", str(size)], check=True)
