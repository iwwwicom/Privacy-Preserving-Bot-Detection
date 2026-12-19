"""
server.py - runs the test lab as a real local HTTP server (127.0.0.1 only).

    python lab/server.py            (port 5001, or set LAB_PORT)

Two copies of the shop live side by side, so the same attack can be sent to both:
    http://127.0.0.1:5001/before/...   no defense
    http://127.0.0.1:5001/after/...    defense on
Control routes for the lab itself:
    GET  /lab/health
    POST /lab/reset?mode=after
    GET  /lab/events?mode=after&since=0     the risk events the defense produced (what the page shows as gauges)

run_scenario.py starts this same server on a free port inside its own process, so the website needs nothing extra.
"""
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from shop import Lab  # noqa: E402

LABS = {"before": Lab(defended=False), "after": Lab(defended=True)}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):          # keep the console quiet
        pass

    def _send(self, status, payload, headers=None):
        if isinstance(payload, (dict, list)):
            data, ctype = json.dumps(payload).encode(), "application/json"
        else:
            data, ctype = str(payload).encode(), "text/plain; charset=utf-8"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _route(self, method):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        parts = u.path.split("/", 2)                      # "/after/v1/boot" -> ['', 'after', 'v1/boot']
        head = parts[1] if len(parts) > 1 else ""
        rest = "/" + (parts[2] if len(parts) > 2 else "")
        if head == "lab":                                 # control routes
            if rest == "/health":
                return self._send(200, {"ok": True, "modes": list(LABS)})
            lab = LABS.get(q.get("mode", ""))
            if lab is None:
                return self._send(400, {"error": "mode must be before or after"})
            if rest == "/reset" and method == "POST":
                lab.reset()
                return self._send(200, {"ok": True})
            if rest == "/events":
                since = int(q.get("since", "0"))
                return self._send(200, {"events": lab.events[since:], "next": len(lab.events)})
            return self._send(404, {"error": "not_found"})
        lab = LABS.get(head)
        if lab is None:
            return self._send(404, {"error": "unknown_mode"})
        headers = {k.lower(): v for k, v in self.headers.items()}
        status, payload, extra, delay = lab.handle(method, rest, headers, q, body)
        if delay:
            time.sleep(delay)                              # the endless export is slow on purpose
        self._send(status, payload, extra)

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")


def make_server(port):
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    srv.daemon_threads = True
    return srv


if __name__ == "__main__":
    port = int(os.environ.get("LAB_PORT", "5001"))
    print(f"Test lab on http://127.0.0.1:{port}  (/before = no defense, /after = defense on)", flush=True)
    make_server(port).serve_forever()
