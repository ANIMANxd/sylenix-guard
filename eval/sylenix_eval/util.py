# SPDX-License-Identifier: Apache-2.0

"""Small shared helpers for the evaluation harness (stdlib only)."""
import hashlib
import json
import os
import socket
import sys
import tempfile
import time
from pathlib import Path


def canonical_json(value):
    """Stable JSON encoding used for hashes, trial ids and metadata."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_text(text):
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_value(value):
    return sha256_text(canonical_json(value))


def stable_seed(base_seed, *parts):
    raw = ":".join([str(base_seed)] + [str(p) for p in parts]).encode("utf-8")
    return int(hashlib.sha256(raw).hexdigest()[:8], 16) % (2 ** 31)


def utc_now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def monotonic_ms():
    return time.perf_counter() * 1000.0


def free_port(host="127.0.0.1"):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind((host, 0))
        return s.getsockname()[1]
    finally:
        s.close()


def is_loopback_host(host):
    if not host:
        return False
    h = host.strip().lower().strip("[]")
    return h in ("127.0.0.1", "localhost", "::1")


def assert_loopback_url(url):
    from urllib.parse import urlparse
    u = urlparse(url)
    if u.scheme not in ("http", "https"):
        raise ValueError("URL scheme must be http or https")
    if not is_loopback_host(u.hostname or ""):
        raise ValueError("only loopback URLs are allowed: %r" % (u.hostname or ""))
    return u


def truncate_text(value, limit=4000):
    if value is None:
        return None
    text = value if isinstance(value, str) else str(value)
    if len(text) <= limit:
        return text
    return text[:limit] + "\n...[truncated %d chars]" % (len(text) - limit)


def safe_name(value):
    out = []
    for ch in str(value):
        if ch.isalnum() or ch in "-_.":
            out.append(ch)
        else:
            out.append("_")
    return "".join(out).strip("._") or "item"


def atomic_write_text(path, text, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="." + path.name + ".", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def write_json(path, value, mode=0o600):
    atomic_write_text(path, json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + "\n", mode)


def read_json(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def python_version():
    return "%d.%d.%d" % sys.version_info[:3]
