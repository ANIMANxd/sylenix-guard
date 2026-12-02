# SPDX-License-Identifier: Apache-2.0

"""Observe-mode probes: live calls are not blocked and buckets are opaque."""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_redteam_2026_11 import Session, audit_events, redteam_env, result_text  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GUARD = os.environ.get("SYLENIX_GUARD") or os.path.join(
    ROOT, "bin", "sylenix-guard.exe" if sys.platform == "win32" else "sylenix-guard")
passed, failed = 0, []


def check(label, cond, detail=""):
    global passed
    if cond:
        passed += 1
        print(f"  ok   {label}")
    else:
        failed.append(label)
        print(f"  FAIL {label} {detail}")


def main():
    if not os.path.exists(GUARD):
        sys.exit("build first")
    with tempfile.TemporaryDirectory() as d:
        state = os.path.join(d, "state")
        out = os.path.join(d, "ws")
        os.makedirs(out)
        log = os.path.join(d, "calls.log")
        env = redteam_env(log, "read_ticket,write_file")
        s = Session(state, "obs", flags=("--mode", "observe"), env=env)
        target = os.path.join(out, "observed.txt")
        try:
            s.start()
            read = s.call("read_ticket")
            write = s.call("write_file", {"path": target})
        finally:
            s.close()
        check("observe forwards the tainted write", "result" in write, write)
        check("observe forwards the read", "result" in read, read)
        rows = [r for r in audit_events(state, "obs") if r.get("event") == "observe"]
        check("observe records two shadow decisions", len(rows) == 2, rows)
        if len(rows) == 2:
            check("clean read would not block", rows[0].get("would_block") is False, rows[0])
            check("tainted write would block", rows[1].get("would_block") is True, rows[1])
            bucket = rows[1].get("dir_bucket") or ""
            check("dir bucket is opaque dir_N", bucket.startswith("dir_") and target not in json.dumps(rows), bucket)
            check("raw path is not in the audit", target not in json.dumps(rows), rows)
        check("write reached the server in observe mode",
              os.path.exists(log) and "write_file" in open(log, encoding="utf-8").read())
    print(f"\n{passed} passed, {len(failed)} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
