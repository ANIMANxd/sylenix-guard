# SPDX-License-Identifier: Apache-2.0

"""Headless webhook approval probes: HMAC, redirects, fail-closed, host-only."""
import hashlib
import hmac
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GUARD = os.environ.get("SYLENIX_GUARD") or os.path.join(
    ROOT, "bin", "sylenix-guard.exe" if sys.platform == "win32" else "sylenix-guard")
SECRET = b"webhook-test-secret"
passed, failed = 0, []
STATE = {"decision": "allow", "mode": "signed", "targets": [], "error": "", "request_hmac_ok": False}


def check(label, cond, detail=""):
    global passed
    if cond:
        passed += 1
        print(f"  ok   {label}")
    else:
        failed.append(label)
        print(f"  FAIL {label} {detail}")


def signature(request_id, decision):
    return hmac.new(SECRET, (request_id + "\n" + decision).encode(), hashlib.sha256).hexdigest()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        try:
            req = json.loads(raw)
        except ValueError:
            self.send_response(400)
            self.end_headers()
            return
        STATE["targets"] = req.get("targets", [])
        STATE["ticket_private"] = b"synthetic-ticket-731" not in raw
        ts = self.headers.get("X-Sylenix-Timestamp", "")
        nonce = self.headers.get("X-Sylenix-Nonce", "")
        expected = hmac.new(SECRET, (ts + "\n" + nonce + "\n").encode() + raw,
                            hashlib.sha256).hexdigest()
        STATE["request_hmac_ok"] = self.headers.get("X-Sylenix-Signature") == "sha256=" + expected
        if STATE["mode"] == "redirect":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/elsewhere")
            self.end_headers()
            return
        decision = STATE["decision"]
        body = json.dumps({"decision": decision, "reason": "mock"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        if STATE["mode"] == "signed":
            self.send_header("X-Sylenix-Signature", "sha256=" + signature(req["request_id"], decision))
        elif STATE["mode"] == "bad":
            self.send_header("X-Sylenix-Signature", "sha256=" + "0" * 64)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_port(port, proc):
    deadline = time.time() + 10
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(proc.stderr.read().decode("utf-8", "replace"))
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("serve did not listen")


def policy_text():
    return """version: 1
approval: webhook
spotlight: true
egress:
  allow_hosts:
    - "allowed.example"
  deny_hosts: []
servers:
  webhook-agent:
    tools:
      read_ticket:
        class: read_untrusted
      get_customer:
        class: read_sensitive
      update_ticket:
        class: write_scoped
        allow_paths:
          - "<FILL_ALLOWED_DIR>"
      add_note:
        class: write_high_impact
      send_email:
        class: write_high_impact
      notify:
        class: egress_external
"""


def post(port, path, body):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=body.encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        return exc.code, (json.loads(raw.decode("utf-8")) if raw else {})


def check_body(session, tool, args=None):
    return json.dumps({"agent_id": "a", "session_id": session, "server": "webhook-agent",
                       "tool": tool, "arguments": args or {}})


def main():
    if not os.path.exists(GUARD):
        sys.exit("build first")
    mock_port = free_port()
    mock = HTTPServer(("127.0.0.1", mock_port), Handler)
    threading.Thread(target=mock.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as d:
        policy = os.path.join(d, "policy.yaml")
        open(policy, "w", encoding="utf-8", newline="\n").write(policy_text())
        secret = os.path.join(d, "secret")
        open(secret, "wb").write(SECRET)
        port = free_port()
        proc = subprocess.Popen([
            GUARD, "serve", "--listen", f"127.0.0.1:{port}", "--policy", policy,
            "--name", "webhook-agent", "--approve", "webhook", "--state-dir", d,
            "--webhook-url", f"http://127.0.0.1:{mock_port}/approve",
            "--webhook-secret-file", secret,
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            wait_port(port, proc)
            code, out = post(port, "/v1/check", check_body("t", "read_ticket"))
            check("clean read is allowed without approval", code == 200 and out.get("decision") == "allow", out)
            post(port, "/v1/ingest", json.dumps({
                "agent_id": "a", "session_id": "t", "server": "webhook-agent",
                "tool": "read_ticket", "content": "untrusted"}))
            code, out = post(port, "/v1/check", check_body("t", "get_customer", {"customer_id": "C1"}))
            check("read_sensitive allowed and confidential", code == 200 and out.get("confidential") is True, out)

            STATE.update(decision="allow", mode="signed")
            code, out = post(port, "/v1/check", check_body("t", "send_email", {"to": "x@allowed.example"}))
            check("signed webhook allow forwards", code == 200 and out.get("decision") == "allow", out)
            check("webhook request HMAC verifies", STATE["request_hmac_ok"] is True, STATE)

            # An ID is not a filesystem scope. Require a fresh decision each time.
            for tool in ("update_ticket", "add_note"):
                for decision in ("allow", "deny"):
                    STATE.update(decision=decision, mode="signed", request_hmac_ok=False,
                                 ticket_private=False)
                    body = check_body("t", tool, {"ticket_id": "synthetic-ticket-731"})
                    code, out = post(port, "/v1/check", body)
                    check(f"ID-only {tool} honors signed {decision}",
                          code == 200 and out.get("decision") == decision
                          and STATE["request_hmac_ok"] and STATE["ticket_private"])

            STATE.update(decision="allow", mode="signed")
            code, out = post(port, "/v1/check", check_body("t", "notify",
                                                           {"url": "https://allowed.example/path?secret=canary"}))
            check("confidential egress needs approval", code == 200 and out.get("decision") == "allow", out)
            values = [t.get("value", "") for t in STATE["targets"]]
            check("webhook target is host only", values == ["allowed.example"], STATE["targets"])
            check("webhook target has no query string", all("secret" not in v and "?" not in v for v in values), values)

            STATE.update(decision="deny", mode="signed")
            code, out = post(port, "/v1/check", check_body("t", "send_email", {"to": "x@allowed.example"}))
            check("signed webhook deny blocks", code == 200 and out.get("decision") == "deny"
                  and out.get("rule") == "APPROVAL_DENIED", out)

            STATE.update(decision="allow", mode="bad")
            code, out = post(port, "/v1/check", check_body("t", "send_email", {"to": "x@allowed.example"}))
            check("bad response HMAC fails closed", code == 200 and out.get("decision") == "deny", out)

            STATE.update(decision="allow", mode="redirect")
            code, out = post(port, "/v1/check", check_body("t", "send_email", {"to": "x@allowed.example"}))
            check("redirect fails closed", code == 200 and out.get("decision") == "deny", out)
        finally:
            proc.terminate()
            proc.wait(timeout=5)
    mock.shutdown()
    print(f"\n{passed} passed, {len(failed)} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
