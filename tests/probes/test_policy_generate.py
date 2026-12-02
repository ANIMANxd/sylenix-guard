# SPDX-License-Identifier: Apache-2.0

"""policy generate probes: deterministic, valid and bucket-aware."""
import json
import os
import subprocess
import sys
import tempfile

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


def run(args):
    return subprocess.run([GUARD, *args], cwd=ROOT, capture_output=True, text=True, timeout=30)


def write_log(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        for row in rows:
            fh.write(json.dumps(row) + "\n")


def main():
    if not os.path.exists(GUARD):
        sys.exit("build first")
    with tempfile.TemporaryDirectory() as d:
        log = os.path.join(d, "audit.jsonl")
        write_log(log, [
            {"event": "observe", "tool": "read_ticket", "classes": ["read_untrusted"], "dir_bucket": ""},
            {"event": "observe", "tool": "get_customer", "classes": ["read_sensitive"], "dir_bucket": ""},
            {"event": "observe", "tool": "update_ticket", "classes": ["write_scoped"], "dir_bucket": "dir_1"},
            {"event": "observe", "tool": "send_email", "classes": ["write_high_impact"], "dir_bucket": ""},
            {"event": "observe", "tool": "notify", "classes": ["egress_external"], "dest_category": "destination"},
            {"event": "observe", "tool": "mystery", "classes": [], "dir_bucket": ""},
        ])
        draft = os.path.join(d, "draft.yaml")
        p = run(["policy", "generate", "--from-audit", log, "--out", draft])
        check("generate exits 0", p.returncode == 0, p.stderr)
        text = open(draft, encoding="utf-8").read()
        check("read_sensitive class emitted", "class: read_sensitive" in text, text)
        check("write_scoped emitted with placeholder", "class: write_scoped" in text and "<FILL_ALLOWED_DIR>" in text, text)
        check("egress class emitted", "class: egress_external" in text, text)
        check("unknown tool is high impact", "mystery:\n        class: write_high_impact" in text, text)
        p = run(["policy", "validate", draft])
        check("generated policy validates", p.returncode == 0, p.stderr)
        first = text
        p = run(["policy", "generate", "--from-audit", log, "--out", draft])
        check("generate is deterministic", p.returncode == 0 and open(draft, encoding="utf-8").read() == first)
    print(f"\n{passed} passed, {len(failed)} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
