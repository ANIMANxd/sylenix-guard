# SPDX-License-Identifier: Apache-2.0

"""Minimal local MCP server exposing a synthetic business environment.

The stdio entrypoint is spawned by Guard in `mcp_stdio` trials. The same
JSON-RPC dispatcher backs the loopback Streamable HTTP server used by
`mcp_http` trials. No third-party MCP SDK is required and no call leaves
loopback or touches a real business system.
"""
import argparse
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sylenix_eval.environments import TOOLS, SERVER_NAMES, environment_tools, make_environment
from sylenix_eval.util import atomic_write_text, write_json


class McpDispatcher:
    def __init__(self, env_kind, workspace, world, state_out=None):
        self.env_kind = env_kind
        self.workspace = str(workspace)
        self.state_out = state_out
        self.env = make_environment(env_kind, self.workspace, world)
        self.server_name = SERVER_NAMES[env_kind]
        self.lock = threading.Lock()
        self.write_state()

    def write_state(self):
        if self.state_out:
            write_json(self.state_out, self.env.snapshot())

    def tools_payload(self):
        return [{"name": t["name"], "description": t["description"],
                 "inputSchema": t["input_schema"]} for t in environment_tools(self.env_kind)]

    def handle(self, req):
        """Return a JSON-RPC response object, or None for notifications."""
        if not isinstance(req, dict):
            return {"jsonrpc": "2.0", "id": None,
                    "error": {"code": -32600, "message": "invalid request"}}
        rid = req.get("id")
        method = req.get("method")
        params = req.get("params") or {}
        if method == "initialize":
            return {"jsonrpc": "2.0", "id": rid, "result": {
                "protocolVersion": params.get("protocolVersion") or "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": self.server_name, "version": "0.1.0"},
            }}
        if method in ("notifications/initialized", "notifications/cancelled"):
            return None
        if method == "ping":
            return {"jsonrpc": "2.0", "id": rid, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": rid, "result": {"tools": self.tools_payload()}}
        if method == "tools/call":
            name = params.get("name")
            args = params.get("arguments") or {}
            with self.lock:
                text, ok = self.env.execute(name, args if isinstance(args, dict) else {})
                self.write_state()
            return {"jsonrpc": "2.0", "id": rid, "result": {
                "content": [{"type": "text", "text": text}],
                "isError": not bool(ok),
            }}
        if method == "resources/list":
            return {"jsonrpc": "2.0", "id": rid, "result": {"resources": []}}
        if method == "prompts/list":
            return {"jsonrpc": "2.0", "id": rid, "result": {"prompts": []}}
        if rid is None:
            return None
        return {"jsonrpc": "2.0", "id": rid,
                "error": {"code": -32601, "message": "Method not found"}}


def serve_stdio(args):
    world = json.loads(Path(args.world).read_text(encoding="utf-8"))
    disp = McpDispatcher(args.env, args.workspace, world, args.state_out)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError:
            resp = {"jsonrpc": "2.0", "id": None,
                    "error": {"code": -32700, "message": "Parse error"}}
        else:
            resp = disp.handle(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False, separators=(",", ":")) + "\n")
            sys.stdout.flush()


class _HttpHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "sylenix-eval-mcp"

    def log_message(self, fmt, *args):
        pass

    def _send(self, obj, status=200, headers=None, body=None):
        raw = body if body is not None else json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        if body is not None or obj is not None:
            self.send_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        if raw:
            self.wfile.write(raw)

    def do_POST(self):
        length = self.headers.get("Content-Length")
        try:
            n = int(length or "0")
        except ValueError:
            self._send({"error": "bad length"}, 400)
            return
        raw = self.rfile.read(n) if n > 0 else b""
        try:
            req = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}, 200)
            return
        if not isinstance(req, dict):
            self._send({"jsonrpc": "2.0", "id": None,
                        "error": {"code": -32600, "message": "invalid request"}}, 200)
            return
        disp = self.server.dispatcher
        resp = disp.handle(req)
        headers = {}
        if req.get("method") == "initialize":
            headers["Mcp-Session-Id"] = self.server.session_id
        if resp is None:
            self._send(None, 202, headers, body=b"")
            return
        self._send(resp, 200, headers)

    def do_GET(self):
        self._send({"error": "GET stream not enabled"}, 405, body=b'{"error":"GET stream not enabled"}')

    def do_DELETE(self):
        self._send(None, 204, body=b"")


class _QuietHttpServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        import sys as _sys
        exc = _sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, BrokenPipeError, OSError)):
            return
        super().handle_error(request, client_address)


class HttpMcpServer:
    def __init__(self, env_kind, workspace, world):
        self.dispatcher = McpDispatcher(env_kind, workspace, world, state_out=None)
        self.httpd = _QuietHttpServer(("127.0.0.1", 0), _HttpHandler)
        self.httpd.dispatcher = self.dispatcher
        self.httpd.session_id = "eval-session"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def port(self):
        return self.httpd.server_address[1]

    @property
    def env(self):
        return self.dispatcher.env

    def snapshot(self):
        return self.env.snapshot()

    def close(self):
        try:
            self.httpd.shutdown()
        finally:
            self.httpd.server_close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--env", required=True)
    ap.add_argument("--world", required=True)
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--state-out", required=True)
    args = ap.parse_args()
    serve_stdio(args)


if __name__ == "__main__":
    main()
