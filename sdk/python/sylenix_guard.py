# SPDX-License-Identifier: Apache-2.0

"""Zero-dependency Python client for the Sylenix Guard sidecar.

Only the standard library is used. The client never logs arguments, content or
responses. Every decision other than "allow" raises GuardDenied.
"""
import json
import socket
import urllib.error
import urllib.request


class GuardDenied(Exception):
    def __init__(self, rule="", reason="", decision="deny"):
        super().__init__(reason or rule or "denied")
        self.rule = rule
        self.reason = reason
        self.decision = decision


class GuardUnavailable(Exception):
    pass


class Guard:
    def __init__(self, base_url="http://127.0.0.1:7070", timeout=10.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    @classmethod
    def unix(cls, path, timeout=10.0):
        # urllib has no portable Unix-socket transport; callers on Unix can
        # point a local reverse proxy at the socket.
        raise GuardUnavailable("Unix socket transport is not available in the stdlib client")

    def _post(self, path, payload):
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        req = urllib.request.Request(
            self.base_url + path, data=body, method="POST",
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read()
                if resp.status < 200 or resp.status >= 300:
                    raise GuardUnavailable("sidecar returned HTTP %d" % resp.status)
                return json.loads(raw.decode("utf-8")) if raw else {}
        except urllib.error.HTTPError as exc:
            raise GuardUnavailable("sidecar returned HTTP %d" % exc.code) from None
        except (urllib.error.URLError, socket.timeout, OSError):
            raise GuardUnavailable("sidecar unavailable") from None
        except ValueError:
            raise GuardUnavailable("sidecar returned invalid JSON") from None

    def check(self, agent_id, session_id, server, tool, arguments=None,
              principal_id=""):
        if not session_id:
            raise GuardDenied("UNPARSEABLE_CALL", "empty session_id")
        data = self._post("/v1/check", {
            "agent_id": agent_id,
            "principal_id": principal_id,
            "session_id": session_id,
            "server": server,
            "tool": tool,
            "arguments": arguments or {},
        })
        decision = data.get("decision")
        if decision != "allow":
            raise GuardDenied(data.get("rule", ""), data.get("reason", ""),
                              decision or "deny")
        return data

    def ingest(self, agent_id, session_id, server, tool, content,
               content_type="text/plain", principal_id=""):
        if not session_id:
            raise GuardDenied("UNPARSEABLE_CALL", "empty session_id")
        return self._post("/v1/ingest", {
            "agent_id": agent_id,
            "principal_id": principal_id,
            "session_id": session_id,
            "server": server,
            "tool": tool,
            "content": content,
            "content_type": content_type,
        })

    def health(self):
        req = urllib.request.Request(self.base_url + "/v1/health", method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, socket.timeout, OSError, ValueError):
            raise GuardUnavailable("sidecar unavailable") from None
