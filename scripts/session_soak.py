# SPDX-License-Identifier: Apache-2.0
"""Exercise a fresh local sidecar at capacity and across idle expiry cycles."""
import argparse
import http.client
import json
import socket
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVER = "support-crm-agent"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def run(binary, limit, cycles, ttl, sample=lambda pid: ""):
    with tempfile.TemporaryDirectory() as state:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        proc = subprocess.Popen([
            binary, "serve", "--listen", f"127.0.0.1:{port}", "--state-dir", state,
            "--policy", ROOT / "templates" / f"{SERVER}.yaml", "--approve", "deny",
            "--max-sessions", str(limit), "--session-ttl", f"{ttl}s",
        ])
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)

        def call(sid, tool, ingest=False, status=200):
            data = dict(agent_id="soak", session_id=sid, server=SERVER, tool=tool)
            if ingest:
                data["content"] = "synthetic"
            else:
                data["arguments"] = {}
            conn.request("POST", "/v1/ingest" if ingest else "/v1/check",
                         json.dumps(data), {"Content-Type": "application/json"})
            response = conn.getresponse()
            require(response.status == status, f"unexpected HTTP status {response.status}")
            return json.loads(response.read())

        try:
            for _ in range(100):
                require(proc.poll() is None, "sidecar exited during startup")
                try:
                    conn.connect()
                    break
                except ConnectionRefusedError:
                    time.sleep(0.05)
            else:
                raise RuntimeError("sidecar did not start")
            print(f"limit={limit} cycles={cycles} ttl={ttl}s", sample(proc.pid), flush=True)
            for cycle in range(cycles):
                if cycle:
                    time.sleep(ttl + 0.25)
                started = time.perf_counter()
                timings = []
                for i in range(limit):
                    sid = f"{cycle}-{i}"
                    t = time.perf_counter_ns()
                    result = call(sid, "get_ticket")
                    timings.append((time.perf_counter_ns() - t) / 1e6)
                    require(result["decision"] == "allow" and not result["tainted"],
                            "new session was not clean")
                    require(call(sid, "get_ticket", ingest=True)["tainted"], "missing taint")
                    require(call(sid, "send_email")["decision"] == "deny", "unexpected allow")
                require(time.perf_counter() - started < ttl, "increase TTL above cycle duration")
                full = call("overflow", "get_ticket", status=503)
                require(full["rule"] == "SESSION_LIMIT" and full["decision"] == "deny",
                        "capacity did not fail closed")
                require(call(f"{cycle}-0", "send_email")["decision"] == "deny",
                        "oldest active session lost protection")
                quarter = limit // 4
                for part, group in enumerate((timings[:quarter], timings[-quarter:])):
                    group.sort()
                    print(f"cycle={cycle+1} {'last' if part else 'first'} quarter "
                          f"new session p50={group[len(group) // 2]:.3f}ms "
                          f"p95={group[(95 * len(group) - 1) // 100]:.3f}ms", flush=True)
                print(f"cycle={cycle+1} full", sample(proc.pid), flush=True)
        finally:
            conn.close()
            proc.terminate()
            proc.wait(timeout=10)
        audit = Path(state) / f"audit-{SERVER}.jsonl"
        with audit.open("rb") as stream:
            require(sum(1 for _ in stream) == cycles * (3 * limit + 1), "audit count mismatch")
        subprocess.run([binary, "audit", "verify", "--file", audit],
                       check=True, stdout=subprocess.DEVNULL, timeout=60)
        print("Capacity, isolation and audit checks passed.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    run(args.binary.resolve(), 10000, 1, 86400)
    run(args.binary.resolve(), 1000, 5, 5)
