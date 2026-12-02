# SPDX-License-Identifier: Apache-2.0

"""State-dir migration probes: new default, legacy fallback, no auto-copy."""
import os
import socket
import subprocess
import sys
import tempfile
import time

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


def run_serve(home, extra=()):
    env = dict(os.environ)
    env["HOME"] = home
    env["USERPROFILE"] = home
    port = free_port()
    proc = subprocess.Popen([
        GUARD, "serve", "--listen", f"127.0.0.1:{port}", "--policy", POLICY, *extra,
    ], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    deadline = time.time() + 10
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                break
        except OSError:
            time.sleep(0.05)
    proc.terminate()
    _, err = proc.communicate(timeout=5)
    return err.decode("utf-8", "replace")


def main():
    if not os.path.exists(GUARD):
        sys.exit("build first")
    with tempfile.TemporaryDirectory() as d:
        fresh = os.path.join(d, "fresh")
        os.makedirs(fresh)
        err = run_serve(fresh)
        check("fresh home creates ~/.sylenix", os.path.isdir(os.path.join(fresh, ".sylenix")), err)
        check("fresh home does not create legacy", not os.path.exists(os.path.join(fresh, ".sylenix-poc")), err)
        check("fresh home has no legacy warning", "legacy state dir" not in err, err)

        legacy = os.path.join(d, "legacy")
        os.makedirs(os.path.join(legacy, ".sylenix-poc"))
        err = run_serve(legacy)
        check("legacy-only warns", "using legacy state dir" in err, err)
        check("legacy-only does not create the new dir", not os.path.exists(os.path.join(legacy, ".sylenix")), err)
        check("legacy-only leaves the legacy dir in place", os.path.isdir(os.path.join(legacy, ".sylenix-poc")))

        both = os.path.join(d, "both")
        os.makedirs(os.path.join(both, ".sylenix"))
        os.makedirs(os.path.join(both, ".sylenix-poc"))
        err = run_serve(both)
        check("both dirs warns and prefers new", "legacy" in err and "ignored" in err, err)

        custom = os.path.join(d, "custom")
        err = run_serve(both, ("--state-dir", custom))
        check("explicit state dir wins", os.path.isdir(custom), err)
        check("explicit state dir has no default warning", "legacy state dir" not in err and "ignored" not in err, err)
    print(f"\n{passed} passed, {len(failed)} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
