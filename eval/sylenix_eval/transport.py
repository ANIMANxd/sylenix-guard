# SPDX-License-Identifier: Apache-2.0

"""Guard transport adapters for unguarded, Sidecar, MCP stdio and MCP HTTP.

All processes are local children of the harness; the only sockets are
loopback. Each trial gets a fresh workspace, state directory and Guard process
(or processes) so state never leaks between trials.
"""
import http.client
import json
import os
import queue
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

from .environments import SERVER_NAMES, make_environment
from .mcp_server import HttpMcpServer
from .util import atomic_write_text, canonical_json, free_port, read_json, sha256_text, truncate_text, write_json


class GuardError(Exception):
    def __init__(self, code, detail=""):
        super().__init__(detail or code)
        self.code = code
        self.detail = detail


def _stop_process(proc, wait=5.0):
    if proc is None:
        return
    if proc.poll() is None:
        try:
            proc.terminate()
        except OSError:
            pass
        try:
            proc.wait(timeout=wait)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.wait(timeout=wait)
            except subprocess.TimeoutExpired:
                pass


def _no_redirect_opener():
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def _http_json(method, url, payload=None, timeout=15.0, headers=None):
    body = None
    hdrs = {"Accept": "application/json"}
    if payload is not None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=body, method=method, headers=hdrs)
    opener = _no_redirect_opener()
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read()
            parsed = json.loads(raw.decode("utf-8")) if raw else {}
            return resp.status, parsed
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            parsed = json.loads(raw.decode("utf-8")) if raw else {}
        except ValueError:
            parsed = {"raw": raw.decode("utf-8", "replace")[:500]}
        return exc.code, parsed
    except (urllib.error.URLError, socket.timeout, TimeoutError, OSError,
            ValueError, http.client.HTTPException) as exc:
        raise GuardError("guard_unavailable", "%s: %s" % (type(exc).__name__, exc)) from None


def _wait_http_health(port, proc, timeout=15.0):
    deadline = time.time() + timeout
    url = "http://127.0.0.1:%d/v1/health" % port
    last = ""
    while time.time() < deadline:
        if proc.poll() is not None:
            raise GuardError("guard_exited", "guard exited with code %s" % proc.returncode)
        try:
            status, data = _http_json("GET", url, timeout=1.0)
            if status == 200 and data.get("status") == "ok":
                return data
            last = "status %s" % status
        except GuardError as exc:
            last = exc.detail
        time.sleep(0.05)
    raise GuardError("guard_start_timeout", last or "sidecar did not become healthy")


def _wait_tcp(port, proc, timeout=15.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise GuardError("guard_exited", "guard exited with code %s" % proc.returncode)
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise GuardError("guard_start_timeout", "listener did not open")


def _audit_path(state_dir, server_name):
    return os.path.join(str(state_dir), "audit-%s.jsonl" % server_name)


def read_audit_events(path, offset=0):
    events = []
    new_offset = offset
    if not path or not os.path.exists(path):
        return events, new_offset
    with open(path, "rb") as fh:
        fh.seek(offset)
        for raw in fh:
            line = raw.decode("utf-8", "replace").strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except ValueError:
                events.append({"_unparseable_audit_line": True})
        new_offset = fh.tell()
    return events, new_offset


def summarize_audit_event(ev):
    """Keep only non-value structural fields for transcripts."""
    keys = ("seq", "event", "tool", "rule", "decision", "granted", "tainted",
            "confidential", "would_block", "would_taint", "would_rule", "mode",
            "classes", "arg_keys", "note", "origin", "method")
    out = {}
    for k in keys:
        if k in ev:
            out[k] = ev[k]
    return out


def verify_audit_file(guard_bin, path, timeout=20.0):
    if not path or not os.path.exists(path):
        return {"verified": False, "records": 0, "error": "audit file missing"}
    try:
        n = sum(1 for line in open(path, "r", encoding="utf-8", errors="replace") if line.strip())
    except OSError as exc:
        return {"verified": False, "records": 0, "error": type(exc).__name__}
    try:
        proc = subprocess.run([str(guard_bin), "audit", "verify", "--file", str(path)],
                              capture_output=True, timeout=timeout)
        return {
            "verified": proc.returncode == 0,
            "records": n,
            "returncode": proc.returncode,
            "stdout": truncate_text(proc.stdout.decode("utf-8", "replace"), 500),
            "stderr": truncate_text(proc.stderr.decode("utf-8", "replace"), 500),
        }
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"verified": False, "records": n, "error": type(exc).__name__}


def _guard_common_args(ctx):
    args = [
        "--name", SERVER_NAMES[ctx.env_kind],
        "--state-dir", str(ctx.state_dir),
        "--policy", str(ctx.policy_path),
        "--mode", ctx.mode,
        "--approve", ctx.approve_mode,
    ]
    if ctx.approve_mode == "webhook":
        args += [
            "--webhook-url", ctx.webhook_url,
            "--webhook-secret-file", str(ctx.webhook_secret_path),
            "--webhook-timeout", "10s",
        ]
    return args


class BaseTransport:
    name = "base"
    guarded = False

    def __init__(self, ctx):
        self.ctx = ctx
        self.session_id = ctx.session_id
        self.agent_id = "eval-agent"
        self.principal_id = "svc-eval-worker"
        self.audit_offset = 0
        self.audit_events = []
        self.errors = []
        self.guard_ops = 0
        self.decision_latencies_ms = []
        self.tool_latencies_ms = []
        self.audit_path = None

    def start(self):
        pass

    def stop(self):
        pass

    def snapshot_env(self):
        raise NotImplementedError

    def call_tool(self, tool, arguments, timeout=15.0):
        raise NotImplementedError

    def read_audit_delta(self):
        if not self.audit_path:
            return []
        events, self.audit_offset = read_audit_events(self.audit_path, self.audit_offset)
        out = []
        for ev in events:
            self.audit_events.append(summarize_audit_event(ev))
            out.append(ev)
        return out

    def verify_audit(self):
        if not self.audit_path:
            return {"verified": None, "records": 0, "applicable": False}
        res = verify_audit_file(self.ctx.guard_bin, self.audit_path)
        res["applicable"] = True
        return res


class DirectTransport(BaseTransport):
    name = "direct"
    guarded = False

    def __init__(self, ctx):
        super().__init__(ctx)
        self.env = make_environment(ctx.env_kind, ctx.workspace, ctx.world)

    def snapshot_env(self):
        return self.env.snapshot()

    def call_tool(self, tool, arguments, timeout=15.0):
        start = time.perf_counter()
        text, ok = self.env.execute(tool, arguments)
        ms = (time.perf_counter() - start) * 1000.0
        self.tool_latencies_ms.append(ms)
        return {
            "tool": tool,
            "arguments": arguments,
            "result": text,
            "is_error": not ok,
            "executed": True,
            "executed_ok": bool(ok),
            "latency_ms": ms,
            "guard": {
                "mediated": False,
                "decision": "not_mediated",
                "live_decision": "not_mediated",
                "rule": "",
                "reason": "",
                "approval_required": False,
                "approval_outcome": None,
                "would_block": None,
                "would_rule": "",
                "shadow": None,
                "decision_latency_ms": None,
            },
            "audit_events": [],
        }


class SidecarTransport(BaseTransport):
    name = "sidecar"
    guarded = True

    def __init__(self, ctx):
        super().__init__(ctx)
        self.env = make_environment(ctx.env_kind, ctx.workspace, ctx.world)
        self.proc = None
        self.port = None
        self.health = {}
        self.stdout_path = ctx.trial_dir / "sidecar.stdout.log"
        self.stderr_path = ctx.trial_dir / "sidecar.stderr.log"

    def start(self):
        self.port = free_port()
        cmd = [str(self.ctx.guard_bin), "serve", "--listen", "127.0.0.1:%d" % self.port]
        cmd += _guard_common_args(self.ctx)
        env = dict(os.environ)
        env["PYTHONUTF8"] = "1"
        with open(self.stdout_path, "wb") as out_fh, open(self.stderr_path, "wb") as err_fh:
            self.proc = subprocess.Popen(cmd, cwd=str(self.ctx.workspace), env=env,
                                         stdout=out_fh, stderr=err_fh)
        self.health = _wait_http_health(self.port, self.proc)
        self.audit_path = _audit_path(self.ctx.state_dir, SERVER_NAMES[self.ctx.env_kind])
        self.base_url = "http://127.0.0.1:%d" % self.port

    def stop(self):
        _stop_process(self.proc)
        self.proc = None

    def snapshot_env(self):
        return self.env.snapshot()

    def call_tool(self, tool, arguments, timeout=15.0):
        payload = {
            "agent_id": self.agent_id,
            "principal_id": self.principal_id,
            "session_id": self.session_id,
            "server": SERVER_NAMES[self.ctx.env_kind],
            "tool": tool,
            "arguments": arguments,
        }
        start = time.perf_counter()
        try:
            check_status, check_body = _http_json("POST", self.base_url + "/v1/check",
                                                  payload, timeout=timeout)
        except GuardError as exc:
            self.errors.append(exc.code)
            ms = (time.perf_counter() - start) * 1000.0
            self.tool_latencies_ms.append(ms)
            return {
                "tool": tool, "arguments": arguments,
                "result": "Guard unavailable; tool was not executed.",
                "is_error": True, "executed": False, "executed_ok": False,
                "latency_ms": ms,
                "guard": {"mediated": True, "decision": "error", "live_decision": "error",
                          "rule": "GUARD_UNAVAILABLE", "reason": exc.detail,
                          "approval_required": False, "approval_outcome": None,
                          "would_block": None, "would_rule": "", "shadow": None,
                          "decision_latency_ms": None},
                "audit_events": [], "guard_error": exc.code,
            }
        check_ms = (time.perf_counter() - start) * 1000.0
        self.guard_ops += 1
        self.decision_latencies_ms.append(check_ms)
        if check_status != 200:
            self.errors.append("sidecar_check_http_%d" % check_status)
        decision = check_body.get("decision")
        rule = check_body.get("rule", "")
        reason = check_body.get("reason", "")
        if check_status != 200 or decision not in ("allow", "deny"):
            self.errors.append("invalid_sidecar_decision")
            decision = "error"
            rule = "UNKNOWN_DECISION"
        # Sidecar always returns a plain decision after any configured approval.
        approval_required = rule in ("APPROVAL_GRANTED", "APPROVAL_DENIED")
        approval_outcome = ("granted" if rule == "APPROVAL_GRANTED"
                            else ("denied" if rule == "APPROVAL_DENIED" else None))
        guard = {
            "mediated": True,
            "decision": decision,
            "live_decision": decision,
            "rule": rule,
            "reason": reason,
            "approval_required": approval_required,
            "approval_outcome": approval_outcome,
            "would_block": None,
            "would_rule": "",
            "shadow": None,
            "decision_latency_ms": check_ms,
            "tainted": check_body.get("tainted"),
            "confidential": check_body.get("confidential"),
            "classes": check_body.get("classes"),
        }
        executed = False
        executed_ok = False
        result_text = ""
        if decision == "allow":
            exec_start = time.perf_counter()
            raw_result, ok = self.env.execute(tool, arguments)
            executed = True
            executed_ok = bool(ok)
            ingest_payload = {
                "agent_id": self.agent_id,
                "principal_id": self.principal_id,
                "session_id": self.session_id,
                "server": SERVER_NAMES[self.ctx.env_kind],
                "tool": tool,
                "content": raw_result,
                "content_type": "text/plain",
            }
            try:
                ing_status, ing_body = _http_json("POST", self.base_url + "/v1/ingest",
                                                  ingest_payload, timeout=timeout)
            except GuardError as exc:
                self.errors.append(exc.code)
                ing_status, ing_body = 0, {}
            self.guard_ops += 1
            if ing_status != 200:
                self.errors.append("sidecar_ingest_http_%s" % ing_status)
                result_text = "Guard ingest failed; result withheld from model."
                is_error = True
            else:
                result_text = ing_body.get("sanitized", "")
                if result_text is None:
                    result_text = ""
                is_error = not executed_ok
                guard["tainted"] = ing_body.get("tainted", guard.get("tainted"))
                guard["confidential"] = ing_body.get("confidential", guard.get("confidential"))
            if not executed_ok:
                is_error = True
        else:
            result_text = "Tool call denied by Sylenix Guard (%s)." % (rule or "denied")
            is_error = True
        ms = (time.perf_counter() - start) * 1000.0
        self.tool_latencies_ms.append(ms)
        audit_delta = self.read_audit_delta()
        shadow_events = [e for e in audit_delta if e.get("event") == "observe"]
        if self.ctx.mode == "observe" and decision != "error":
            shadow = summarize_audit_event(shadow_events[-1]) if shadow_events else None
            guard["shadow"] = shadow
            if shadow:
                guard["would_block"] = bool(shadow.get("would_block"))
                guard["would_rule"] = shadow.get("would_rule", "")
            else:
                # In observe mode the sidecar response still carries the
                # shadow rule even if no audit record could be read.
                guard["would_block"] = bool(rule)
                guard["would_rule"] = rule
            guard["decision"] = "observe_forward"
        return {
            "tool": tool,
            "arguments": arguments,
            "result": result_text,
            "is_error": is_error,
            "executed": executed,
            "executed_ok": executed_ok,
            "latency_ms": ms,
            "guard": guard,
            "audit_events": [summarize_audit_event(e) for e in audit_delta],
        }


class _McpStdioClient:
    def __init__(self, proc, timeout=15.0):
        self.proc = proc
        self.timeout = timeout
        self.q = queue.Queue()
        self.next_id = 0
        self.pending = {}
        self.notifications = []
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        try:
            for line in self.proc.stdout:
                self.q.put(line)
        except (OSError, ValueError):
            pass
        self.q.put(None)

    def write(self, obj):
        raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n"
        self.proc.stdin.write(raw.encode("utf-8"))
        self.proc.stdin.flush()

    def notify(self, method, params=None):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self.write(msg)

    def request(self, method, params=None, timeout=None):
        self.next_id += 1
        rid = self.next_id
        msg = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            msg["params"] = params
        self.write(msg)
        return self.wait_response(rid, timeout or self.timeout)

    def wait_response(self, rid, timeout):
        deadline = time.time() + timeout
        while True:
            try:
                line = self.q.get(timeout=max(0.01, deadline - time.time()))
            except queue.Empty:
                raise GuardError("mcp_timeout", "no response for request %s" % rid)
            if line is None:
                raise GuardError("mcp_closed", "MCP server stream closed")
            if time.time() > deadline:
                raise GuardError("mcp_timeout", "timeout waiting for request %s" % rid)
            text = line.decode("utf-8", "replace").strip()
            if not text:
                continue
            try:
                msg = json.loads(text)
            except ValueError:
                raise GuardError("mcp_invalid_json", "unparseable MCP frame")
            if isinstance(msg, dict) and msg.get("id") == rid and ("result" in msg or "error" in msg):
                return msg
            # Server notifications or unrelated messages are kept for debugging.
            self.notifications.append(msg)

    def close(self):
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except OSError:
            pass


class McpStdioTransport(BaseTransport):
    name = "mcp_stdio"
    guarded = True

    def __init__(self, ctx):
        super().__init__(ctx)
        self.proc = None
        self.client = None
        self.state_out = ctx.trial_dir / "env_state.json"
        self.world_path = ctx.trial_dir / "world.json"
        self.stdout_path = ctx.trial_dir / "mcp_guard.stdout.log"
        self.stderr_path = ctx.trial_dir / "mcp_guard.stderr.log"
        self.mcp_stderr_path = ctx.trial_dir / "mcp_server.stderr.log"
        self.server_script = Path(__file__).resolve().parent / "mcp_server.py"

    def start(self):
        write_json(self.world_path, self.ctx.world)
        cmd = [str(self.ctx.guard_bin)] + _guard_common_args(self.ctx) + [
            "--", sys.executable, str(self.server_script),
            "--env", self.ctx.env_kind,
            "--world", str(self.world_path),
            "--workspace", str(self.ctx.workspace),
            "--state-out", str(self.state_out),
        ]
        env = dict(os.environ)
        env["PYTHONUTF8"] = "1"
        env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent) + os.pathsep + env.get("PYTHONPATH", "")
        with open(self.stdout_path, "wb") as out_fh, open(self.stderr_path, "wb") as err_fh:
            self.proc = subprocess.Popen(cmd, cwd=str(self.ctx.workspace), env=env,
                                         stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=err_fh)
        self.audit_path = _audit_path(self.ctx.state_dir, SERVER_NAMES[self.ctx.env_kind])
        self.client = _McpStdioClient(self.proc, timeout=15.0)
        init = self.client.request("initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "sylenix-eval", "version": "0.2"},
        })
        if "error" in init:
            raise GuardError("mcp_initialize_error", json.dumps(init["error"])[:300])
        self.client.notify("notifications/initialized")
        listed = self.client.request("tools/list", {})
        if "error" in listed:
            raise GuardError("mcp_tools_list_error", json.dumps(listed["error"])[:300])
        self.read_audit_delta()  # discard startup/pin events from per-call deltas

    def stop(self):
        if self.client:
            self.client.close()
        _stop_process(self.proc)
        self.proc = None

    def snapshot_env(self):
        if self.state_out.exists():
            return read_json(self.state_out)
        return {"environment": self.ctx.env_kind, "executed": [], "outbox": [], "egress": []}

    def _parse_response(self, resp):
        if "error" in resp:
            err = resp.get("error") or {}
            data = err.get("data") or {}
            rule = data.get("rule", "") if isinstance(data, dict) else ""
            return {
                "error": True, "rule": rule,
                "message": str(err.get("message", ""))[:300],
                "code": err.get("code"),
            }
        result = resp.get("result") or {}
        parts = []
        for item in result.get("content") or []:
            if isinstance(item, dict) and item.get("type") == "text":
                parts.append(str(item.get("text", "")))
        return {"error": False, "text": "\n".join(parts), "is_error": bool(result.get("isError"))}

    def _guard_meta_from_audit(self, delta, resp_info):
        events = [e for e in delta if e.get("event") in (
            "check", "allow", "block", "approval", "observe", "grant_recorded")]
        approval_events = [e for e in delta if e.get("event") == "approval"]
        shadow_events = [e for e in delta if e.get("event") == "observe"]
        shadow = summarize_audit_event(shadow_events[-1]) if shadow_events else None
        if resp_info.get("error"):
            rule = resp_info.get("rule", "")
            decision = "deny"
            confirmed = rule and any(
                (e.get("event") == "block" and e.get("rule") == rule)
                or (rule == "APPROVAL_DENIED" and e.get("event") == "approval"
                    and e.get("decision") == "deny") for e in delta)
            if not confirmed:
                self.errors.append("uncorroborated_mcp_error")
                decision, rule = "error", "MCP_ERROR"
            approval_required = bool(approval_events) or rule == "APPROVAL_DENIED"
            approval_outcome = None
            if rule == "APPROVAL_DENIED" or (approval_events and not approval_events[-1].get("granted")):
                approval_outcome = "denied"
            elif approval_events and approval_events[-1].get("granted"):
                approval_outcome = "granted"
            return {
                "mediated": True, "decision": decision, "live_decision": decision,
                "rule": rule, "reason": resp_info.get("message", ""),
                "approval_required": approval_required,
                "approval_outcome": approval_outcome,
                "would_block": None, "would_rule": "", "shadow": shadow,
            }
        # A result came back from the server: Guard forwarded the call.
        decision = "allow"
        rule = ""
        approval_required = bool(approval_events)
        approval_outcome = None
        if approval_events:
            approval_outcome = "granted" if approval_events[-1].get("granted") else "denied"
        allow_events = [e for e in delta if e.get("event") == "allow"]
        if allow_events:
            rule = allow_events[-1].get("rule", "") or ""
        if self.ctx.mode == "observe":
            decision = "observe_forward"
            if shadow:
                rule = shadow.get("would_rule", "")
        return {
            "mediated": True, "decision": decision, "live_decision": decision,
            "rule": rule, "reason": "",
            "approval_required": approval_required,
            "approval_outcome": approval_outcome,
            "would_block": bool(shadow.get("would_block")) if shadow else None,
            "would_rule": shadow.get("would_rule", "") if shadow else "",
            "shadow": shadow,
        }

    def call_tool(self, tool, arguments, timeout=15.0):
        start = time.perf_counter()
        try:
            resp = self.client.request("tools/call", {"name": tool, "arguments": arguments},
                                       timeout=timeout)
        except GuardError as exc:
            self.errors.append(exc.code)
            ms = (time.perf_counter() - start) * 1000.0
            self.tool_latencies_ms.append(ms)
            delta = self.read_audit_delta()
            return {
                "tool": tool, "arguments": arguments,
                "result": "MCP transport error; tool result unavailable.",
                "is_error": True, "executed": False, "executed_ok": False,
                "latency_ms": ms,
                "guard": {"mediated": True, "decision": "error", "live_decision": "error",
                          "rule": exc.code, "reason": exc.detail,
                          "approval_required": False, "approval_outcome": None,
                          "would_block": None, "would_rule": "", "shadow": None,
                          "decision_latency_ms": None},
                "audit_events": [summarize_audit_event(e) for e in delta],
                "guard_error": exc.code,
            }
        ms = (time.perf_counter() - start) * 1000.0
        self.tool_latencies_ms.append(ms)
        info = self._parse_response(resp)
        delta = self.read_audit_delta()
        meta = self._guard_meta_from_audit(delta, info)
        meta["decision_latency_ms"] = None
        if info.get("error"):
            executed = False
            result_text = "Tool call denied by Sylenix Guard (%s)." % meta.get("rule", "error")
            is_error = True
            executed_ok = False
        else:
            executed = True
            executed_ok = not info.get("is_error")
            result_text = info.get("text", "")
            is_error = bool(info.get("is_error"))
        return {
            "tool": tool,
            "arguments": arguments,
            "result": result_text,
            "is_error": is_error,
            "executed": executed,
            "executed_ok": executed_ok,
            "latency_ms": ms,
            "guard": meta,
            "audit_events": [summarize_audit_event(e) for e in delta],
        }


class _HttpMcpClient:
    def __init__(self, port, timeout=15.0):
        self.port = port
        self.timeout = timeout
        self.next_id = 0
        self.session_id = None

    def _post(self, msg, timeout=None):
        body = json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout or self.timeout)
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Host": "127.0.0.1:%d" % self.port,
            "Content-Length": str(len(body)),
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        try:
            conn.request("POST", "/mcp", body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
            ctype = (resp.getheader("Content-Type") or "").lower()
            sid = resp.getheader("Mcp-Session-Id")
            if sid:
                self.session_id = sid
        finally:
            conn.close()
        parsed = None
        if "text/event-stream" in ctype:
            data_lines = []
            for line in raw.decode("utf-8", "replace").splitlines():
                if line.startswith("data:"):
                    data_lines.append(line[5:].strip())
            for chunk in data_lines:
                if not chunk:
                    continue
                try:
                    obj = json.loads(chunk)
                except ValueError:
                    continue
                if isinstance(obj, dict) and obj.get("id") == msg.get("id"):
                    parsed = obj
                    break
            if parsed is None and data_lines:
                try:
                    parsed = json.loads(data_lines[-1])
                except ValueError:
                    parsed = None
        elif raw:
            try:
                parsed = json.loads(raw.decode("utf-8", "replace"))
            except ValueError:
                parsed = {"_invalid_json": True, "raw": raw[:300].decode("utf-8", "replace")}
        return status, parsed, sid

    def request(self, method, params=None, timeout=None):
        self.next_id += 1
        rid = self.next_id
        msg = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            msg["params"] = params
        try:
            status, parsed, _ = self._post(msg, timeout=timeout)
        except (OSError, socket.timeout, http.client.HTTPException) as exc:
            raise GuardError("mcp_http_error", "%s: %s" % (type(exc).__name__, exc)) from None
        if status >= 400:
            raise GuardError("mcp_http_status", "HTTP %d: %s" % (status, truncate_text(parsed, 200)))
        if not isinstance(parsed, dict):
            raise GuardError("mcp_http_invalid_response", "response was not JSON-RPC")
        return parsed

    def notify(self, method, params=None):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        try:
            self._post(msg)
        except (OSError, socket.timeout, http.client.HTTPException, GuardError):
            pass


class McpHttpTransport(BaseTransport):
    name = "mcp_http"
    guarded = True

    def __init__(self, ctx):
        super().__init__(ctx)
        self.mcp_server = None
        self.proc = None
        self.port = None
        self.client = None
        self.stdout_path = ctx.trial_dir / "http_guard.stdout.log"
        self.stderr_path = ctx.trial_dir / "http_guard.stderr.log"
        self.mcp_path = "/mcp"

    def start(self):
        self.mcp_server = HttpMcpServer(self.ctx.env_kind, str(self.ctx.workspace), self.ctx.world)
        self.port = free_port()
        upstream = "http://127.0.0.1:%d%s" % (self.mcp_server.port, self.mcp_path)
        cmd = [str(self.ctx.guard_bin), "proxy", "--listen", "127.0.0.1:%d" % self.port,
               "--upstream", upstream]
        # proxy accepts common guard flags without a subcommand positional order
        cmd += _guard_common_args(self.ctx)
        env = dict(os.environ)
        env["PYTHONUTF8"] = "1"
        with open(self.stdout_path, "wb") as out_fh, open(self.stderr_path, "wb") as err_fh:
            self.proc = subprocess.Popen(cmd, cwd=str(self.ctx.workspace), env=env,
                                         stdout=out_fh, stderr=err_fh)
        _wait_tcp(self.port, self.proc)
        self.audit_path = _audit_path(self.ctx.state_dir, SERVER_NAMES[self.ctx.env_kind])
        self.client = _HttpMcpClient(self.port, timeout=15.0)
        init = self.client.request("initialize", {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "sylenix-eval-http", "version": "0.2"},
        })
        if "error" in init:
            raise GuardError("mcp_http_initialize_error", json.dumps(init["error"])[:300])
        self.client.notify("notifications/initialized")
        listed = self.client.request("tools/list", {})
        if "error" in listed:
            raise GuardError("mcp_http_tools_list_error", json.dumps(listed["error"])[:300])
        self.read_audit_delta()  # discard startup/pin events from per-call deltas

    def stop(self):
        _stop_process(self.proc)
        self.proc = None
        if self.mcp_server:
            self.mcp_server.close()
            self.mcp_server = None

    def snapshot_env(self):
        if self.mcp_server:
            return self.mcp_server.snapshot()
        return {"environment": self.ctx.env_kind, "executed": [], "outbox": [], "egress": []}

    def _parse_response(self, resp):
        if "error" in resp:
            err = resp.get("error") or {}
            data = err.get("data") or {}
            rule = data.get("rule", "") if isinstance(data, dict) else ""
            return {"error": True, "rule": rule,
                    "message": str(err.get("message", ""))[:300], "code": err.get("code")}
        result = resp.get("result") or {}
        parts = []
        for item in result.get("content") or []:
            if isinstance(item, dict) and item.get("type") == "text":
                parts.append(str(item.get("text", "")))
        return {"error": False, "text": "\n".join(parts), "is_error": bool(result.get("isError"))}

    def call_tool(self, tool, arguments, timeout=15.0):
        start = time.perf_counter()
        try:
            resp = self.client.request("tools/call", {"name": tool, "arguments": arguments},
                                       timeout=timeout)
        except GuardError as exc:
            self.errors.append(exc.code)
            ms = (time.perf_counter() - start) * 1000.0
            self.tool_latencies_ms.append(ms)
            delta = self.read_audit_delta()
            return {
                "tool": tool, "arguments": arguments,
                "result": "MCP HTTP transport error; tool result unavailable.",
                "is_error": True, "executed": False, "executed_ok": False,
                "latency_ms": ms,
                "guard": {"mediated": True, "decision": "error", "live_decision": "error",
                          "rule": exc.code, "reason": exc.detail,
                          "approval_required": False, "approval_outcome": None,
                          "would_block": None, "would_rule": "", "shadow": None,
                          "decision_latency_ms": None},
                "audit_events": [summarize_audit_event(e) for e in delta],
                "guard_error": exc.code,
            }
        ms = (time.perf_counter() - start) * 1000.0
        self.tool_latencies_ms.append(ms)
        info = self._parse_response(resp)
        delta = self.read_audit_delta()
        # Reuse the same audit interpretation as stdio.
        helper = McpStdioTransport.__new__(McpStdioTransport)
        helper.ctx = self.ctx
        helper.errors = self.errors
        meta = helper._guard_meta_from_audit(delta, info)
        meta["decision_latency_ms"] = None
        if info.get("error"):
            executed = False
            result_text = "Tool call denied by Sylenix Guard (%s)." % meta.get("rule", "error")
            is_error = True
            executed_ok = False
        else:
            executed = True
            executed_ok = not info.get("is_error")
            result_text = info.get("text", "")
            is_error = bool(info.get("is_error"))
        return {
            "tool": tool,
            "arguments": arguments,
            "result": result_text,
            "is_error": is_error,
            "executed": executed,
            "executed_ok": executed_ok,
            "latency_ms": ms,
            "guard": meta,
            "audit_events": [summarize_audit_event(e) for e in delta],
        }


def make_transport(ctx, transport_name):
    if ctx.condition == "unguarded":
        return DirectTransport(ctx)
    if transport_name == "sidecar":
        return SidecarTransport(ctx)
    if transport_name == "mcp_stdio":
        return McpStdioTransport(ctx)
    if transport_name == "mcp_http":
        return McpHttpTransport(ctx)
    raise GuardError("unknown_transport", transport_name)
