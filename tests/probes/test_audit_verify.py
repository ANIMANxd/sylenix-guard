# SPDX-License-Identifier: Apache-2.0

"""Audit chain probes: restart continuity, verification and legacy rejection."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GUARD = os.environ.get("SYLENIX_GUARD") or os.path.join(
    ROOT, "bin", "sylenix-guard.exe" if sys.platform == "win32" else "sylenix-guard")
POLICY = os.path.join(ROOT, "templates", "support-crm-agent.yaml")
passed, failed = 0, []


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


def start(state, mode="observe"):
    port = free_port()
    proc = subprocess.Popen([
        GUARD, "serve", "--listen", f"127.0.0.1:{port}", "--policy", POLICY,
        "--state-dir", state, "--mode", mode,
    ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    wait_port(port, proc)
    return proc, port


def check_call(port, session, tool):
    body = json.dumps({"agent_id": "a", "session_id": session, "server": "support-crm-agent",
                       "tool": tool, "arguments": {}}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}/v1/check", data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def run(args):
    return subprocess.run([GUARD, *args], cwd=ROOT, capture_output=True, text=True, timeout=30)


def rows(path):
    return [json.loads(line) for line in open(path, encoding="utf-8") if line.strip()]


def ingest_customer(port):
    body = json.dumps(dict(agent_id="a", session_id="s", server="support-crm-agent",
                           tool="get_customer", content="synthetic")).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}/v1/ingest", data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.load(resp)["confidential"]


def crash_recovery(state):
    path = Path(state) / "audit-support-crm-agent.jsonl"
    proc, port = start(state, "enforce")
    try:
        check("confidential before kill", ingest_customer(port))
        check("email blocked before kill", check_call(port, "s", "send_email")["decision"] == "deny")
    finally:
        proc.kill()
        proc.wait(timeout=5)
    before = path.read_bytes()
    check("both acknowledged records survived kill", len(rows(path)) == 2)
    proc, port = start(state, "enforce")
    try:
        result = check_call(port, "s", "get_ticket")
        check("restart restores both latches", result["tainted"] and result["confidential"])
        check("email blocked before re-ingest", check_call(port, "s", "send_email")["decision"] == "deny")
        other = check_call(port, "unrelated", "get_ticket")
        check("unrelated session stays clean", not other["tainted"] and not other["confidential"])
        check("re-ingest restores confidentiality", ingest_customer(port))
        check("email blocked after re-ingest", check_call(port, "s", "send_email")["decision"] == "deny")
    finally:
        proc.kill()
        proc.wait(timeout=5)
    intact = path.read_bytes()
    check("kill and restart preserve audit chain", intact.startswith(before) and len(rows(path)) == 7
          and run(["audit", "verify", "--file", str(path)]).returncode == 0)
    result = run(["serve", "--listen", f"127.0.0.1:{free_port()}", "--policy", POLICY,
                  "--state-dir", state, "--max-sessions", "1"])
    check("lowered capacity refuses startup without dropping an active session",
          result.returncode == 2 and "session limit" in result.stderr and path.read_bytes() == intact)
    for label, damaged in [("modified history", intact.replace(b'"ingest"', b'"other"', 1)),
                           ("missing newline", intact[:-1]), ("partial JSON", intact[:-12]),
                           ("modified tail", intact.rstrip()[:-1] + b',"extra":1}\n')]:
        path.write_bytes(damaged)
        check(f"verify rejects {label}", run(["audit", "verify", "--file", str(path)]).returncode == 1)
        result = run(["serve", "--listen", f"127.0.0.1:{free_port()}", "--policy", POLICY,
                      "--state-dir", state])
        check(f"startup rejects {label} without changing evidence",
              result.returncode == 2 and "audit log" in result.stderr and path.read_bytes() == damaged)


def main():
    if not os.path.exists(GUARD):
        sys.exit("build first")
    with tempfile.TemporaryDirectory() as d:
        crash_recovery(os.path.join(d, "crash"))
        state = os.path.join(d, "state")
        proc, port = start(state)
        try:
            check_call(port, "a", "get_ticket")
            check_call(port, "b", "get_ticket")
        finally:
            proc.terminate()
            proc.wait(timeout=5)
        path = os.path.join(state, "audit-support-crm-agent.jsonl")
        data = rows(path)
        check("first run writes chained rows", len(data) >= 2 and data[0].get("seq") == 1, data[:1])
        check("rows link prev_hash", all(data[i]["prev_hash"] == data[i-1]["hash"] for i in range(1, len(data))))
        p = run(["audit", "verify", "--file", path])
        check("verify accepts the chain", p.returncode == 0, p.stderr)
        last = data[-1]["seq"]

        proc, port = start(state)
        try:
            check_call(port, "c", "get_ticket")
        finally:
            proc.terminate()
            proc.wait(timeout=5)
        data = rows(path)
        check("restart continues seq", data[-1]["seq"] == last + 1, (last, data[-1].get("seq")))
        p = run(["audit", "verify", "--file", path])
        check("verify accepts the restarted chain", p.returncode == 0, p.stderr)

        raw = open(path, "rb").read()
        raw = raw[:-3] + bytes([raw[-3] ^ 1]) + raw[-2:]
        open(path, "wb").write(raw)
        p = run(["audit", "verify", "--file", path])
        check("tamper is rejected", p.returncode == 1, p.stderr)

        legacy = os.path.join(d, "legacy.jsonl")
        open(legacy, "w", encoding="utf-8", newline="\n").write(
            '{"ts":"2026-01-01T00:00:00Z","event":"start"}\n')
        p = run(["audit", "verify", "--file", legacy])
        check("legacy file is not claimed chained", p.returncode == 1, p.stderr)
        p = run(["audit", "verify", "--file", legacy, "--allow-legacy"])
        check("allow-legacy inspects only", p.returncode == 0, p.stderr)
    print(f"\n{passed} passed, {len(failed)} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
