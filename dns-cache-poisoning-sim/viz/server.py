"""Tiny dependency-free server for the frontend.

    python -m viz.server            # then open http://localhost:8000

GET /                -> the page
GET /api/run?...     -> runs the real simulation, returns the event list (JSON)
    defense=0|1  txid_space=256  rtt=20  pps=10000  seed=<int, optional>
"""
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from dns_demo.harness.config import Config   # noqa: E402
from viz.trace import run_traced              # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
RUN_LOCK = __import__("threading").Lock()     # the sim uses global random state


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path in ("/", "/index.html"):
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                return self._send(200, f.read(), "text/html; charset=utf-8")
        if u.path == "/api/run":
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            try:
                cfg = Config(defense_on=q.get("defense") == "1",
                             rtt_ms=int(q.get("rtt", 20)),
                             attacker_pps=int(q.get("pps", 10000)),
                             txid_space=max(2, min(65536, int(q.get("txid_space", 256)))),
                             max_attempts=int(q.get("max_attempts", 3000)))
                seed = int(q["seed"]) if q.get("seed") else None
            except ValueError:
                return self._send(400, b'{"error":"bad parameter"}', "application/json")
            with RUN_LOCK:
                result = run_traced(cfg, seed)
            return self._send(200, json.dumps(result).encode(), "application/json")
        self._send(404, b"not found", "text/plain")

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    print(f"DNS poisoning visualizer on http://localhost:{port}")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
