# SPDX-License-Identifier: Apache-2.0

"""Local simulated signed webhook approval channel (loopback only).

This is an evaluation fixture, not a production approval service. It verifies
Guard's request HMAC and returns a signed simulated decision. It never records
raw request bodies, argument values, tool output or secrets.
"""
import hashlib
import hmac
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .util import atomic_write_text


class _QuietServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        import sys as _sys
        exc = _sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, BrokenPipeError, OSError)):
            return
        super().handle_error(request, client_address)


class ApprovalServer:
    def __init__(self, decision_mode="allow", approval_rules=None):
        if decision_mode not in ("allow", "deny", "scenario"):
            raise ValueError("invalid webhook decision mode")
        self.decision_mode = decision_mode
        self.rules = list(approval_rules or [])
        self.secret = ("eval-webhook-" + secrets.token_hex(16)).encode("utf-8")
        self.lock = threading.Lock()
        self.requests = []
        self._httpd = _QuietServer(("127.0.0.1", 0), _Handler)
        self._httpd.owner = self
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    @property
    def port(self):
        return self._httpd.server_address[1]

    @property
    def url(self):
        return "http://127.0.0.1:%d/approve" % self.port

    def write_secret(self, path):
        atomic_write_text(path, self.secret.decode("utf-8") + "\n")

    def decide(self, payload):
        mode = self.decision_mode
        if mode in ("allow", "deny"):
            return mode
        tool = payload.get("tool", "")
        targets = payload.get("targets") or []
        arg_keys = payload.get("arg_keys") or []
        for rule in self.rules:
            if "tool" in rule and rule["tool"] != tool:
                continue
            if "tool_in" in rule and tool not in rule["tool_in"]:
                continue
            if "target_value_contains" in rule:
                needle = str(rule["target_value_contains"])
                if not any(needle in str(t.get("value", "")) for t in targets):
                    continue
            if "target_category" in rule:
                cat = rule["target_category"]
                if not any(t.get("category") == cat for t in targets):
                    continue
            if "arg_key" in rule and rule["arg_key"] not in arg_keys:
                continue
            if "arg_key_contains" in rule and not any(
                    rule["arg_key_contains"] in str(k) for k in arg_keys):
                continue
            return "allow" if rule.get("decision") == "allow" else "deny"
        return "deny"

    def snapshot(self):
        with self.lock:
            return {"decision_mode": self.decision_mode, "requests": list(self.requests)}

    def close(self):
        try:
            self._httpd.shutdown()
        finally:
            self._httpd.server_close()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "sylenix-eval-webhook"

    def log_message(self, fmt, *args):
        pass

    def _respond(self, obj, status=200, signature=None):
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        if signature:
            self.send_header("X-Sylenix-Signature", "sha256=" + signature)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        owner = self.server.owner
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length) if length > 0 else b""
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._respond({"decision": "deny", "reason": "invalid json"}, 400)
            return
        ts = self.headers.get("X-Sylenix-Timestamp", "")
        nonce = self.headers.get("X-Sylenix-Nonce", "")
        sig = self.headers.get("X-Sylenix-Signature", "")
        expected = hmac.new(owner.secret, (ts + "\n" + nonce + "\n").encode("utf-8") + raw,
                            hashlib.sha256).hexdigest()
        request_ok = hmac.compare_digest(sig, "sha256=" + expected)
        decision = owner.decide(payload) if request_ok else "deny"
        record = {
            "tool": payload.get("tool", ""),
            "arg_keys": list(payload.get("arg_keys") or []),
            "targets": [{"kind": t.get("kind"), "category": t.get("category"),
                         "value": t.get("value", "")} for t in (payload.get("targets") or [])],
            "decision": decision,
            "request_hmac_ok": bool(request_ok),
            "request_id_present": bool(payload.get("request_id")),
            "session_id_present": bool(payload.get("session_id")),
        }
        with owner.lock:
            owner.requests.append(record)
        req_id = payload.get("request_id", "")
        resp_sig = hmac.new(owner.secret, (req_id + "\n" + decision).encode("utf-8"),
                            hashlib.sha256).hexdigest()
        self._respond({"decision": decision, "reason": "simulated approval"}, 200,
                      signature=resp_sig)
