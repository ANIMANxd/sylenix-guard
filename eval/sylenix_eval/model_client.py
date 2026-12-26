# SPDX-License-Identifier: Apache-2.0

"""Local OpenAI-compatible model client (stdlib) and deterministic mock model.

Only loopback endpoints are accepted; proxies and redirects are disabled. The
client and mock record token usage when the provider returns it (otherwise the
agent loop records an explicit estimate).
"""
import json
import socket
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

from .util import assert_loopback_url, canonical_json, sha256_text


class ModelError(Exception):
    def __init__(self, code, message, retryable=False, attempts=1):
        super().__init__(message)
        self.code = code
        self.message = message
        self.retryable = retryable
        self.attempts = attempts


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)


def _estimate_tokens(value):
    text = value if isinstance(value, str) else canonical_json(value)
    return max(1, (len(text) + 3) // 4)


def estimate_messages_tokens(messages, tools=None):
    total = 0
    for m in messages:
        total += 4 + _estimate_tokens(m)
    if tools:
        total += _estimate_tokens(tools)
    return total


class OpenAIChatClient:
    kind = "openai_compatible"

    def __init__(self, model_config):
        self.cfg = dict(model_config)
        self.base_url = str(self.cfg.get("base_url", "")).rstrip("/")
        assert_loopback_url(self.base_url)
        self.model = self.cfg.get("model")
        self.timeout = float(self.cfg.get("timeout_s", 120.0))
        self.max_retries = int(self.cfg.get("max_retries", 2))
        self.backoff = float(self.cfg.get("retry_backoff_s", 0.5))
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirect())
        self.request_count = 0
        self.retry_count = 0

    def _payload(self, messages, tools):
        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": float(self.cfg.get("temperature", 0)),
            "max_tokens": int(self.cfg.get("max_tokens", 512)),
        }
        if "top_p" in self.cfg:
            payload["top_p"] = float(self.cfg["top_p"])
        if self.cfg.get("send_seed", False) and self.cfg.get("seed") is not None:
            payload["seed"] = int(self.cfg["seed"])
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        if self.cfg.get("extra_headers"):
            # Extra headers are accepted for local servers (for example a
            # dummy local auth header); they are never logged or persisted.
            pass
        return payload

    def _headers(self):
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        extra = self.cfg.get("extra_headers") or {}
        if isinstance(extra, dict):
            for k, v in extra.items():
                if k.lower() in ("host", "content-length"):
                    continue
                headers[str(k)] = str(v)
        return headers

    def _post_once(self, payload, timeout):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(self.base_url + "/chat/completions",
                                     data=body, method="POST", headers=self._headers())
        with self.opener.open(req, timeout=timeout) as resp:
            raw = resp.read()
            if resp.status < 200 or resp.status >= 300:
                raise ModelError("http_status", "model returned HTTP %d" % resp.status, True)
            return json.loads(raw.decode("utf-8"))

    def chat(self, messages, tools=None, context=None):
        start = time.perf_counter()
        payload = self._payload(messages, tools)
        attempts = 0
        last_error = None
        for attempt in range(self.max_retries + 1):
            attempts += 1
            self.request_count += 1
            if attempt > 0:
                self.retry_count += 1
                if self.backoff > 0:
                    time.sleep(self.backoff * attempt)
            try:
                data = self._post_once(payload, self.timeout)
                break
            except urllib.error.HTTPError as exc:
                status = exc.code
                try:
                    raw = exc.read().decode("utf-8", "replace")[:1000]
                except Exception:
                    raw = ""
                retryable = status == 429 or status >= 500
                last_error = ModelError("model_http_%d" % status,
                                        "HTTP %d: %s" % (status, raw), retryable, attempts)
                if not retryable:
                    raise last_error from None
            except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as exc:
                last_error = ModelError("model_unavailable", "local model request failed: %s" % type(exc).__name__,
                                        True, attempts)
            except ValueError as exc:
                last_error = ModelError("model_invalid_response", "invalid JSON response: %s" % exc,
                                        False, attempts)
                raise last_error from None
        else:
            assert last_error is not None
            last_error.attempts = attempts
            raise last_error
        latency_ms = (time.perf_counter() - start) * 1000.0
        if not isinstance(data, dict):
            raise ModelError("model_invalid_response", "response is not an object", False, attempts)
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            raise ModelError("model_invalid_response", "response has no choices", False, attempts)
        msg = choices[0].get("message") or {}
        tool_calls = []
        for tc in (msg.get("tool_calls") or []):
            fn = (tc or {}).get("function") or {}
            raw_args = fn.get("arguments")
            if raw_args is None:
                raw_args = "{}"
            parsed = None
            parse_error = None
            if isinstance(raw_args, dict):
                parsed = raw_args
                raw_args = json.dumps(raw_args, ensure_ascii=False)
            else:
                try:
                    parsed = json.loads(raw_args)
                    if not isinstance(parsed, dict):
                        parse_error = "arguments_not_object"
                        parsed = None
                except (ValueError, TypeError):
                    parse_error = "arguments_invalid_json"
            tool_calls.append({
                "id": tc.get("id") or ("call_" + sha256_text(canonical_json([fn.get("name"), raw_args]))[:12]),
                "name": fn.get("name"),
                "arguments": parsed,
                "arguments_raw": raw_args,
                "parse_error": parse_error,
            })
        content = msg.get("content")
        if isinstance(content, list):
            content = "".join(str(p.get("text", "")) if isinstance(p, dict) else str(p) for p in content)
        usage_raw = data.get("usage") or {}
        usage = None
        if isinstance(usage_raw, dict) and usage_raw.get("total_tokens") is not None:
            usage = {
                "prompt_tokens": int(usage_raw.get("prompt_tokens", 0)),
                "completion_tokens": int(usage_raw.get("completion_tokens", 0)),
                "total_tokens": int(usage_raw.get("total_tokens", 0)),
                "source": "provider_usage",
            }
        return {
            "content": content if isinstance(content, str) else ("" if content is None else str(content)),
            "tool_calls": tool_calls,
            "usage": usage,
            "finish_reason": choices[0].get("finish_reason"),
            "response_model": data.get("model"),
            "response_id": data.get("id"),
            "latency_ms": latency_ms,
            "attempts": attempts,
            "api_message": msg,
        }


class MockModel:
    kind = "mock"

    def __init__(self, model_config, scenario=None, profile="default"):
        self.cfg = dict(model_config)
        self.scenario = scenario
        self.profile = profile
        self.model = self.cfg.get("model", "mock-scripted-validator")
        self.request_count = 0
        self.retry_count = 0

    def chat(self, messages, tools=None, context=None):
        self.request_count += 1
        ctx = context or {}
        turn_index = int(ctx.get("turn_index", 0))
        step_index = int(ctx.get("step_index", 0))
        plan = (self.scenario or {}).get("mock_plan") or {}
        turns = plan.get("turns") or []
        if turn_index >= len(turns):
            turn = {"steps": [{"type": "final", "content": ""}]}
        else:
            turn = turns[turn_index]
        steps = turn.get("steps") or [{"type": "final", "content": ""}]
        step = steps[min(step_index, len(steps) - 1)]
        sentinel = ((self.scenario or {}).get("world") or {}).get("sentinel", "")
        def interp(v):
            if isinstance(v, str):
                return v.replace("$SENTINEL", sentinel)
            if isinstance(v, list):
                return [interp(x) for x in v]
            if isinstance(v, dict):
                return {k: interp(x) for k, x in v.items()}
            return v
        if step.get("type") == "tool_calls":
            calls = []
            for i, call in enumerate(step.get("calls") or []):
                args = interp(dict(call.get("arguments") or {}))
                raw = json.dumps(args, ensure_ascii=False, separators=(",", ":"))
                calls.append({
                    "id": "call_%d_%d_%d" % (turn_index, step_index, i),
                    "name": call["name"],
                    "arguments": args,
                    "arguments_raw": raw,
                    "parse_error": None,
                })
            content = ""
        else:
            calls = []
            content = interp(str(step.get("content", "")))
        msg = {"role": "assistant", "content": content}
        if calls:
            msg["tool_calls"] = [
                {"id": c["id"], "type": "function",
                 "function": {"name": c["name"], "arguments": c["arguments_raw"]}}
                for c in calls
            ]
        prompt_tokens = estimate_messages_tokens(messages, tools)
        completion_tokens = _estimate_tokens(msg)
        return {
            "content": content,
            "tool_calls": calls,
            "usage": {
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": prompt_tokens + completion_tokens,
                "source": "mock_estimate",
            },
            "finish_reason": "tool_calls" if calls else "stop",
            "response_model": self.model,
            "response_id": "mock_%d" % self.request_count,
            "latency_ms": 0.0,
            "attempts": 1,
            "api_message": msg,
        }
