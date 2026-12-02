# SPDX-License-Identifier: Apache-2.0

"""SDK tests use a local mock so they never touch a real guard or network."""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sylenix_guard import Guard, GuardDenied, GuardUnavailable  # noqa: E402

passed, failed = 0, []


def check(label, cond, detail=""):
    global passed
    if cond:
        passed += 1
        print(f"  ok   {label}")
    else:
        failed.append(label)
        print(f"  FAIL {label} {detail}")


class Handler(BaseHTTPRequestHandler):
    decision = "allow"

    def log_message(self, *args):
        pass

    def do_GET(self):
        body = json.dumps({"status": "ok"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        body = json.dumps({
            "decision": Handler.decision,
            "rule": "APPROVAL_DENIED" if Handler.decision != "allow" else "",
            "reason": "mock",
            "tainted": False,
            "confidential": False,
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    g = Guard(f"http://127.0.0.1:{srv.server_port}", timeout=3)
    try:
        Handler.decision = "allow"
        out = g.check("a", "t1", "s", "read_ticket", {"id": 1})
        check("allow returns the decision", out.get("decision") == "allow")
        check("ingest returns a result", "sanitized" not in out)

        Handler.decision = "deny"
        try:
            g.check("a", "t1", "s", "send_email", {})
            check("deny raises GuardDenied", False)
        except GuardDenied:
            check("deny raises GuardDenied", True)

        Handler.decision = "future-state"
        try:
            g.check("a", "t1", "s", "send_email", {})
            check("unknown decision fails closed", False)
        except GuardDenied as exc:
            check("unknown decision fails closed", exc.decision == "future-state")

        try:
            g.check("a", "", "s", "read_ticket", {})
            check("empty session fails closed", False)
        except GuardDenied as exc:
            check("empty session fails closed", exc.rule == "UNPARSEABLE_CALL")
    finally:
        srv.shutdown()
    try:
        Guard("http://127.0.0.1:1", timeout=0.2).check("a", "t", "s", "x", {})
        check("unavailable fails closed", False)
    except GuardUnavailable:
        check("unavailable fails closed", True)
    print(f"\n{passed} passed, {len(failed)} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
