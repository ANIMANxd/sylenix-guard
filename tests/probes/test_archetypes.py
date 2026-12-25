# SPDX-License-Identifier: Apache-2.0

"""Archetype templates load and enforce a benign workflow end-to-end."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GUARD = os.environ.get("SYLENIX_GUARD") or os.path.join(
    ROOT, "bin", "sylenix-guard.exe" if sys.platform == "win32" else "sylenix-guard")
passed, failed = 0, []

CASES = [
    ("support-crm-agent.yaml", "support-crm-agent", "get_ticket", "get_customer", "send_email", "notify_webhook"),
    ("kyc-doc-agent.yaml", "kyc-doc-agent", "extract_document", "ocr_page", "update_kyc_status", "fetch_registry"),
    ("finance-sql-agent.yaml", "finance-sql-agent", "run_select", "run_select", "run_mutation", "send_report"),
    ("email-ops-agent.yaml", "email-ops-agent", "list_messages", None, "send_email", None),
]


def check(label, cond, detail=""):
    global passed
    if cond:
        passed += 1
        print(f"  ok   {label}")
    else:
        failed.append(label)
        print(f"  FAIL {label} {detail}")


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


def post(port, path, body):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=body.encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        return exc.code, (json.loads(raw.decode("utf-8")) if raw else {})


def body(agent, session, server, tool, args=None):
    return json.dumps({"agent_id": agent, "session_id": session, "server": server,
                       "tool": tool, "arguments": args or {}})


def run_case(filename, server, read_tool, sensitive_tool, high_tool, egress_tool):
    policy = os.path.join(ROOT, "templates", filename)
    p = subprocess.run([GUARD, "policy", "validate", policy], cwd=ROOT,
                       capture_output=True, text=True, timeout=30)
    check(f"{filename}: validates", p.returncode == 0, p.stderr)
    port = free_port()
    proc = subprocess.Popen([
        GUARD, "serve", "--listen", f"127.0.0.1:{port}", "--policy", policy,
        "--name", server, "--approve", "deny",
    ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        wait_port(port, proc)
        code, out = post(port, "/v1/check", body("a", "s1", server, read_tool))
        check(f"{filename}: clean read allowed", code == 200 and out.get("decision") == "allow", out)
        post(port, "/v1/ingest", json.dumps({
            "agent_id": "a", "session_id": "s1", "server": server,
            "tool": read_tool, "content": "untrusted business data", "content_type": "text/plain"}))
        if sensitive_tool:
            code, out = post(port, "/v1/check", body("a", "s1", server, sensitive_tool,
                                                     {"customer_id": "C1"} if "customer" in sensitive_tool else {}))
            check(f"{filename}: read_sensitive allowed and confidential",
                  code == 200 and out.get("decision") == "allow" and out.get("confidential") is True, out)
        code, out = post(port, "/v1/check", body("a", "s1", server, high_tool))
        check(f"{filename}: high-impact denied after taint",
              code == 200 and out.get("decision") == "deny", out)
        if egress_tool:
            code, out = post(port, "/v1/check", body("a", "s1", server, egress_tool,
                                                     {"url": "https://allowed.example/report"}))
            check(f"{filename}: egress denied by empty allowlist",
                  code == 200 and out.get("decision") == "deny", out)
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def support_workflow():
    """Check routine work and separate path-scoped writes from CRM API calls."""
    sys.path.insert(0, os.path.join(ROOT, "sdk", "python"))
    from sylenix_guard import Guard, GuardDenied

    server = "support-crm-agent"
    session = ("support", "case-1", server)
    with tempfile.TemporaryDirectory() as tmp:
        notes = Path(tmp) / "notes"
        notes.mkdir()
        template = Path(ROOT, "templates", server + ".yaml").read_text(encoding="utf-8")
        policy = Path(tmp) / "policy.yaml"
        policy.write_text(template.replace("<FILL_ALLOWED_DIR>", notes.as_posix()), encoding="utf-8")
        port = free_port()
        proc = subprocess.Popen([
            GUARD, "serve", "--listen", f"127.0.0.1:{port}", "--state-dir", tmp,
            "--policy", str(policy), "--name", server, "--approve", "deny",
        ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            wait_port(port, proc)
            guard = Guard(f"http://127.0.0.1:{port}")
            for tool, args in [
                ("search_tickets", {"query": "delivery status"}),
                ("get_ticket", {"ticket_id": "T1"}),
                ("get_customer", {"customer_id": "C1"}),
                ("add_note", {"path": str(notes / "T1.txt"), "note": "Reviewed"}),
                ("update_ticket", {"path": str(notes / "T1.json"), "status": "open"}),
            ]:
                try:
                    guard.check(*session, tool, args)
                except GuardDenied:
                    check(f"routine {tool} allowed", False)
                    return
                result = guard.ingest(*session, tool, "Synthetic tool result")
                check(f"routine {tool} allowed and ingested", result.get("tainted") is True)

            for label, tool, args in [
                ("ID-only update", "update_ticket", {"ticket_id": "T1", "status": "open"}),
                ("out-of-scope note", "add_note", {"path": str(Path(tmp) / "outside.txt")}),
            ]:
                try:
                    guard.check(*session, tool, args)
                except GuardDenied as exc:
                    check(f"{label} denied", exc.rule in ("TAINT_SINK", "APPROVAL_DENIED"))
                else:
                    check(f"{label} denied", False)
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def main():
    if not os.path.exists(GUARD):
        sys.exit("build first")
    support_workflow()
    for case in CASES:
        run_case(*case)
    print(f"\n{passed} passed, {len(failed)} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
