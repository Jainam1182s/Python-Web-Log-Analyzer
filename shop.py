"""Loopback-only training storefront. No credentials, payments or user input."""
import json
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock, Thread

from collector import DB, collect

SHOP_DB = DB.with_name("storefront.sqlite3")
PAGES = {
    "/": ("Field Notes", "Everyday stationery", "Browse the collection and open your cart."),
    "/journal.html": ("Pocket journal", "Graph paper · 96 pages", "A compact book for field notes."),
    "/pen.html": ("Studio pen", "Fine point · blue ink", "A refillable pen for daily writing."),
    "/cart.html": ("Your cart", "Demo only", "This training shop does not process orders."),
}


def page(route):
    title, subtitle, detail = PAGES.get(route, ("Item unavailable", "404", "This item has been retired."))
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} | Field Notes</title><link rel="icon" href="data:,">
<style>
body{{background:#f6f3ea;color:#1a3e38;font:17px/1.6 system-ui;margin:8vh auto;padding:0 6%;max-width:840px}}
h1{{font:clamp(40px,8vw,80px) Georgia,serif;margin:50px 0 12px}}
nav{{display:flex;gap:12px;flex-wrap:wrap;margin:38px 0}}
a{{padding:12px 18px;background:#164e43;color:white;border-radius:6px;text-decoration:none}}
a:hover{{background:#256758}}small{{letter-spacing:2px}}
</style><small>FIELD NOTES / TRAINING STOREFRONT</small>
<h1>{title}</h1><strong>{subtitle}</strong><p>{detail}</p>
<nav><a href="./">Home</a><a href="journal.html">Journal</a><a href="pen.html">Pen</a>
<a href="cart.html">Cart</a><a href="retired.html">Retired item</a></nav>
<p>Each page visit makes a real HTTP request. Check the monitoring dashboard for its status.</p></html>""".encode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # Never print the raw request target.

    def do_GET(self):
        if self.headers.get("Host") != f"127.0.0.1:{self.server.server_port}":
            self.send_error(400)
            return
        route = self.path.split("?", 1)[0]
        status = 200 if route in PAGES else 404
        body = page(route)
        # Unknown paths may contain sensitive information. Store a constant label.
        safe = route if route in PAGES or route == "/retired.html" else "/unknown"
        event = dict(source="access", timestamp=datetime.now(timezone.utc).isoformat(),
                     ip=self.client_address[0], status=status, url=safe, method="GET",
                     size=len(body), protocol=self.request_version)
        with self.server.write_lock:
            collect([json.dumps(event)], self.server.path)
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Shop:
    def __init__(self, path=SHOP_DB):
        self.path = path
        self.lock = Lock()
        self.server = None
        self.url = None

    def start(self):
        with self.lock:
            if self.server is None:
                server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
                server.path = self.path
                server.write_lock = Lock()
                Thread(target=server.serve_forever, daemon=True).start()
                self.server = server
                self.url = f"http://127.0.0.1:{server.server_port}/"
            return self.url

    def stop(self):
        with self.lock:
            if self.server:
                self.server.shutdown()
                self.server.server_close()
                self.server = self.url = None


shop = Shop()
