"""Verify control of one HTTPS origin and check its health. No redirects or proxies."""
from collections import deque
from datetime import datetime, timezone
import hashlib
import http.client
import ipaddress
import re
import secrets
import socket
import ssl
import threading
import time

PROOF = "/.well-known/web-log-analyzer.txt"
INTERVAL = 60


def domain(url):
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    match = re.fullmatch(rf"https://((?:{label}\.)+[a-z]{{2,63}})/?", url.strip().lower())
    if not match or len(match[1]) > 253:
        raise ValueError("Use the HTTPS homepage of a public domain you administer.")
    return match[1]


def public_address(host):
    # IPv4 only. Resolve once, check every answer and connect to the chosen literal.
    answers = socket.getaddrinfo(host+".", 443, socket.AF_INET, socket.SOCK_STREAM)
    ips = [ipaddress.IPv4Address(a[4][0]) for a in answers]
    if not ips or any(not ip.is_global or ip.is_multicast or ip.is_reserved for ip in ips):
        raise ValueError("Public IPv4 required")
    return str(ips[0])


class PinnedHTTPS(http.client.HTTPSConnection):
    def connect(self):
        with socket.create_connection((public_address(self.host), 443), timeout=5) as raw:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


def request(host, path):
    conn = PinnedHTTPS(host, timeout=5, context=ssl.create_default_context())
    try:
        conn.request("GET", path, headers={"User-Agent":"WebLogAnalyzer/1", "Connection":"close"})
        expires = ssl.cert_time_to_seconds(conn.sock.getpeercert()["notAfter"])
        response = conn.getresponse()
        body = response.read(128) if path == PROOF else b""
        headers = ("Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options")
        return response.status, body, int((expires-time.time())//86400), [
            h for h in headers if not response.getheader(h)]
    finally:
        conn.close()


def verified(host, proof):
    code, body, *_ = request(host, PROOF)
    return code == 200 and secrets.compare_digest(body.strip(), proof.encode())


class Site:
    def __init__(self, host, proof, key):
        self.host, self.proof = host, proof
        self.digest = hashlib.sha256(key.encode()).digest()
        self.stop = threading.Event()
        self.dirty = threading.Event()
        self.dirty.set()
        self.samples = deque(maxlen=60)
        self.valid_until = time.monotonic()+120
        self.lock = threading.Lock()

    def matches(self, key):
        return (not self.stop.is_set() and
                secrets.compare_digest(self.digest, hashlib.sha256(key.encode()).digest()))

    def allowed(self, key):
        return self.matches(key) and time.monotonic() < self.valid_until

    def check(self):
        row = {"checked_utc":datetime.now(timezone.utc).isoformat(timespec="seconds")}
        try:
            if not verified(self.host, self.proof):
                self.stop.set()
                row.update(state="Proof missing · reconnect")
            else:
                self.valid_until = time.monotonic()+120
                start = time.monotonic()
                code, _, days, absent = request(self.host, "/")
                row.update(state="Healthy" if 200 <= code < 300 else "Review response",
                           status=code, latency_ms=round(1000*(time.monotonic()-start)),
                           tls_days_left=days, missing_headers=", ".join(absent))
        except (OSError, ValueError, http.client.HTTPException):
            row.update(state="Check failed · verify DNS, TLS and connectivity")
        with self.lock:
            self.samples.appendleft(row)

    def watch(self):
        while not self.stop.is_set():
            self.check()
            if self.stop.wait(INTERVAL):
                break


SITES = {}
LOCK = threading.Lock()


def connect(host, proof):
    if host != domain("https://"+host) or not verified(host, proof):
        raise ValueError("Verification failed")
    key = secrets.token_urlsafe(32)
    site = Site(host, proof, key)
    with LOCK:
        if host in SITES:
            SITES[host].stop.set()
        SITES[host] = site
    threading.Thread(target=site.watch, daemon=True).start()
    return key


def disconnect(host):
    with LOCK:
        site = SITES.pop(host, None)
        if site:
            site.stop.set()
