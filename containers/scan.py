"""Scan the exact locally built service, including unfixed advisories."""
import collections
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def scan(service):
    with tempfile.TemporaryDirectory() as directory:
        image = Path(directory, "image.tar").resolve()
        subprocess.run(["docker", "save", "-o", str(image), service+"-local"], check=True)
        output = subprocess.check_output([
            "docker", "run", "--rm", "-v", f"{image}:/image.tar:ro",
            "aquasec/trivy:0.77.0", "image", "--input", "/image.tar",
            "--scanners", "vuln", "--list-all-pkgs", "--format", "json",
        ])
    reports = json.loads(output)["Results"]
    packages = collections.Counter()
    findings = []
    for report in reports:
        packages[report.get("Class")] += len(report.get("Packages", []))
        findings.extend(report.get("Vulnerabilities", []))
    print(service, "scanned package counts", dict(packages))
    if not packages["os-pkgs"]:
        raise SystemExit("Missing OS package coverage")
    if service == "edge" and not any(r.get("Type") == "gobinary" and
                                     r["Target"].endswith("/caddy") and r.get("Packages")
                                     for r in reports):
        raise SystemExit("Missing Caddy Go package coverage")
    for v in findings:
        print(v["Severity"], v["VulnerabilityID"], v["PkgName"], v["InstalledVersion"],
              "fix", v.get("FixedVersion") or "not published")
    print(service, "total findings", len(findings))
    if findings:
        raise SystemExit(1)


if __name__ == "__main__":
    scan(sys.argv[1])
