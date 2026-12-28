"""Query OSV for public dependency versions even when PyPI lacks the wheel."""
from importlib.metadata import version

import httpx
from packaging.version import Version


def check():
    findings = []
    for name, minimum in (("pillow", "13.1.0.dev0"), ("setuptools", "78.1.1")):
        installed = version(name)
        if Version(installed) < Version(minimum):
            raise SystemExit(f"Update {name} before deploying")
        payload = {"package": {"ecosystem": "PyPI", "name": name}, "version": installed}
        result = httpx.post("https://api.osv.dev/v1/query", json=payload, timeout=30)
        response = result.raise_for_status().json()
        ids = [item["id"] for item in response.get("vulns", [])]
        print(name, installed, ids or "No OSV matches")
        findings.extend(ids)
    if findings:
        raise SystemExit("Review dependency advisories before deploying")


if __name__ == "__main__":
    check()
