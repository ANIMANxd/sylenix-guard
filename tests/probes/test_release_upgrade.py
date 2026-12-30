# SPDX-License-Identifier: Apache-2.0
"""Run with a v0.3.0 binary and candidate binary, both passed as paths."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import test_install as fixtures


def exercise(previous, candidate):
    with tempfile.TemporaryDirectory() as base:
        home, project, cfg, env = fixtures.setup_tree(base)
        env.update(LOCALAPPDATA=home, HERMES_HOME=os.path.join(home, ".hermes"),
                   CLAUDE_CONFIG_DIR=os.path.join(home, ".claude"))
        files = fixtures.build_configs(home, project, cfg)
        original = {p: fixtures.canonical(p) for p, _ in files}
        exe = Path(base) / ("guard.exe" if sys.platform == "win32" else "guard")
        def run(*args):
            return subprocess.run([str(exe), *args], cwd=project, env=env, check=True,
                                  text=True, capture_output=True).stdout
        shutil.copy2(previous or candidate, exe)
        assert ("0.3.0" if previous else "0.4.0") in run("version")
        run("install", "--yes")
        wrapped = {p: Path(p).read_bytes() for p, _ in files}
        assert all(fixtures.canonical(p) != original[p] for p in wrapped)
        if previous:
            shutil.copy2(candidate, exe)
        assert "0.4.0" in run("version")
        run("install", "--yes")
        assert wrapped == {p: Path(p).read_bytes() for p in wrapped}
        run("uninstall", "--yes")
        assert original == {p: fixtures.canonical(p) for p in wrapped}
        print("PASS", "upgrade" if previous else "fresh", len(files), "configs")


if __name__ == "__main__":
    exercise(None, sys.argv[2])
    exercise(sys.argv[1], sys.argv[2])
