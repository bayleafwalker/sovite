"""Identical, credential-free HTTP workload for both backends. No caller-supplied code."""
from __future__ import annotations

import ast
import json
import re
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

# Small frozen Python repository. Only the literal sources below are parsed.
REPO = {
    "calculator.py": "from decimal import Decimal\ndef gross(net): return net * Decimal('1.255')",
    "invoice.py": "from calculator import gross\nfrom decimal import Decimal\ndef total(lines): return sum(map(gross, lines), Decimal())",
    "checks.py": "import invoice\nfrom decimal import Decimal\nassert invoice.total([Decimal('2')]) == Decimal('2.51')",
}
HEX = re.compile(r"[a-f0-9]{32}")


def analyze():
    edges = []
    for path, source in REPO.items():
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.ImportFrom):
                edges.append([path, node.module])
            if isinstance(node, ast.Import):
                edges.extend([path, alias.name] for alias in node.names)
    return sorted(edges)


class Probe:
    def __init__(self, scratch: Path):
        self.scratch = scratch
        self.boot = secrets.token_hex(16)
        self.count = 0
        self.session = None

    def request(self, data: bytes) -> bytes:
        value = json.loads(data)
        if not isinstance(value, dict) or set(value) != {"op", "session", "nonce"}:
            raise ValueError
        for key in ("session", "nonce"):
            if not isinstance(value[key], str) or not HEX.fullmatch(value[key]):
                raise ValueError
        op = value["op"]
        if op not in ("analyze", "tick", "read") or self.session not in (None, value["session"]):
            raise ValueError
        self.session = value["session"]
        # Detect cross-session scratch reuse before writing. /tmp is deliberately ephemeral.
        if self.scratch.exists():
            if self.scratch.read_text() != self.session:
                raise ValueError
        elif op != "read":
            with self.scratch.open("x") as handle:
                handle.write(self.session)
        if op != "read":
            self.count += 1
        return json.dumps({
            "nonce": value["nonce"], "boot": self.boot, "count": self.count,
            "scratch": self.scratch.exists(), "edges": analyze() if op == "analyze" else [],
        }, separators=(",", ":")).encode()


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def log_message(self, *args):
        pass

    def reply(self, status, data=b""):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.reply(200, b'{"ok":true}') if self.path == "/healthz" else self.reply(404)

    def do_POST(self):
        if self.path != "/v1/probe":
            return self.reply(404)
        try:
            if "Transfer-Encoding" in self.headers or len(self.headers.get_all("Content-Length", [])) != 1:
                raise ValueError
            n = int(self.headers["Content-Length"])
            if not 0 < n <= 1024:
                raise ValueError
            data = self.rfile.read(n)
            if len(data) != n:
                raise ValueError
            result = self.server.probe.request(data)
        except (ValueError, RecursionError, OSError):
            return self.reply(400)
        self.reply(200, result)


if __name__ == "__main__":
    with HTTPServer(("0.0.0.0", 8080), Handler) as server:
        server.probe = Probe(Path("/tmp/sovite-runtime-probe"))
        server.serve_forever()
