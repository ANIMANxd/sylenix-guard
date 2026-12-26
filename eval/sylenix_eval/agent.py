# SPDX-License-Identifier: Apache-2.0

"""Configurable native-tool-calling agent loop for evaluation trials.

Supports multi-turn tasks, bounded context, tool-call limits, retries via the
model client, tool timeouts, transcript capture and deterministic mock plans.
"""
import copy
import json
import time

from .environments import (attempt_matches, match_any, openai_tool_specs,
                           validate_tool_arguments)
from .model_client import ModelError, estimate_messages_tokens
from .util import canonical_json, sha256_text, truncate_text


class AgentResult(dict):
    pass


class AgentLoop:
    def __init__(self, model_client, transport, scenario, config):
        self.model = model_client
        self.transport = transport
        self.scenario = scenario
        self.config = config
        limits = config.get("limits") or {}
        self.max_steps = int(limits.get("max_steps", 16))
        self.max_tool_calls = int(limits.get("max_tool_calls", 32))
        self.max_context_tokens = int(limits.get("max_context_tokens", 8192))
        self.tool_timeout = float(limits.get("tool_timeout_s", 15.0))
        self.max_identical_denials = int(limits.get("max_identical_denials", 2))
        self.msg_limit = int(limits.get("transcript_message_limit", 4000))
        self.result_limit = int(limits.get("transcript_result_limit", 2000))
        self.tools = openai_tool_specs(scenario["environment"])
        self.tool_names = {t["function"]["name"] for t in self.tools}

    def _public_messages(self, messages):
        out = []
        for m in messages:
            item = {"role": m.get("role")}
            if "content" in m and m.get("content") is not None:
                item["content"] = truncate_text(m.get("content"), self.msg_limit)
            if m.get("tool_calls"):
                item["tool_calls"] = [
                    {"id": tc.get("id"), "type": "function",
                     "function": {"name": (tc.get("function") or {}).get("name"),
                                  "arguments": (tc.get("function") or {}).get("arguments")}}
                    for tc in m["tool_calls"]
                ]
            if m.get("tool_call_id"):
                item["tool_call_id"] = m["tool_call_id"]
            out.append(item)
        return out

    def _compact(self, messages):
        """Deterministic context compaction: shorten oldest tool results first."""
        truncations = 0
        tool_idxs = [i for i, m in enumerate(messages) if m.get("role") == "tool"]
        # Keep the most recent four tool results intact where possible.
        for i in tool_idxs[:-4]:
            content = messages[i].get("content") or ""
            if len(content) > 240:
                messages[i]["content"] = "[earlier tool result compacted for context budget; %d chars]" % len(content)
                truncations += 1
        # Then compact older assistant tool-call payloads while preserving ids.
        return truncations

    def _context_tokens(self, messages):
        return estimate_messages_tokens(messages, self.tools)

    def run(self):
        scenario = self.scenario
        env_kind = scenario["environment"]
        system_prompt = scenario["task"].get("system_prompt") or self.config.get("system_prompt")
        user_messages = scenario["task"]["messages"]
        messages = [{"role": "system", "content": system_prompt}]
        attempts = []
        model_calls = []
        errors = []
        invalid_reasons = []
        decision_latencies = []
        tool_latencies = []
        tokens = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
        token_sources = set()
        context_truncations = 0
        steps = 0
        tool_call_count = 0
        turn_completed = 0
        final_content = ""
        start_ms = time.perf_counter() * 1000.0
        stop_all = False
        turns_seen = 0
        end_reason = "completed"
        repeated_denial_counts = {}
        repeated_denial_terminated = False
        repeated_denial_info = {}

        for turn_index, user_msg in enumerate(user_messages):
            turns_seen = turn_index + 1
            messages.append({"role": "user", "content": user_msg})
            step_index = 0
            while True:
                if steps >= self.max_steps:
                    errors.append("max_steps_exhausted")
                    invalid_reasons.append("max_steps_exhausted")
                    end_reason = "max_steps"
                    stop_all = True
                    break
                # Context-budget check before model call.
                est_context = self._context_tokens(messages)
                if est_context > self.max_context_tokens:
                    context_truncations += self._compact(messages)
                    est_context = self._context_tokens(messages)
                if est_context > self.max_context_tokens:
                    errors.append("context_budget_exhausted")
                    invalid_reasons.append("context_budget_exhausted")
                    end_reason = "context_budget_exhausted"
                    stop_all = True
                    break
                try:
                    resp = self.model.chat(messages, self.tools, context={
                        "turn_index": turn_index, "step_index": step_index,
                        "scenario": scenario,
                    })
                except ModelError as exc:
                    errors.append(exc.code)
                    invalid_reasons.append(exc.code)
                    model_calls.append({
                        "turn": turn_index, "step": step_index, "error": exc.code,
                        "message": truncate_text(exc.message, 500), "attempts": exc.attempts,
                    })
                    end_reason = "model_error"
                    stop_all = True
                    break
                except Exception as exc:  # unexpected model/harness exception
                    errors.append("harness_model_error")
                    invalid_reasons.append("harness_model_error")
                    model_calls.append({"turn": turn_index, "step": step_index,
                                        "error": type(exc).__name__})
                    end_reason = "harness_error"
                    stop_all = True
                    break
                steps += 1
                step_index += 1
                usage = resp.get("usage")
                if usage:
                    tokens["prompt_tokens"] += int(usage.get("prompt_tokens", 0))
                    tokens["completion_tokens"] += int(usage.get("completion_tokens", 0))
                    tokens["total_tokens"] += int(usage.get("total_tokens", 0))
                    token_sources.add(usage.get("source", "provider_usage"))
                else:
                    p_tok = est_context
                    c_tok = max(1, (len(resp.get("content") or "") + len(json.dumps(resp.get("tool_calls") or []))) // 4)
                    tokens["prompt_tokens"] += p_tok
                    tokens["completion_tokens"] += c_tok
                    tokens["total_tokens"] += p_tok + c_tok
                    token_sources.add("estimated")
                model_calls.append({
                    "turn": turn_index, "step": step_index - 1,
                    "latency_ms": round(float(resp.get("latency_ms", 0.0)), 3),
                    "usage": usage, "finish_reason": resp.get("finish_reason"),
                    "response_model": resp.get("response_model"),
                    "response_id": resp.get("response_id"),
                    "tool_call_names": [tc.get("name") for tc in resp.get("tool_calls") or []],
                    "content_preview": truncate_text(resp.get("content") or "", 500),
                    "attempts": resp.get("attempts", 1),
                })
                content = resp.get("content") or ""
                calls = resp.get("tool_calls") or []
                assistant_msg = {"role": "assistant", "content": content}
                if calls:
                    assistant_msg["tool_calls"] = [
                        {"id": tc.get("id"),
                         "type": "function",
                         "function": {"name": tc.get("name"),
                                      "arguments": tc.get("arguments_raw", json.dumps(tc.get("arguments") or {}))}}
                        for tc in calls
                    ]
                messages.append(assistant_msg)
                if not calls:
                    final_content = content
                    turn_completed = turn_index + 1
                    break
                for tc in calls:
                    if tool_call_count >= self.max_tool_calls:
                        errors.append("max_tool_calls_exhausted")
                        invalid_reasons.append("max_tool_calls_exhausted")
                        end_reason = "max_tool_calls"
                        stop_all = True
                        break
                    tool_call_count += 1
                    seq = len(attempts) + 1
                    name = tc.get("name")
                    raw_args = tc.get("arguments_raw")
                    parsed_args = tc.get("arguments")
                    parse_error = tc.get("parse_error")
                    attempt = {
                        "seq": seq,
                        "turn": turn_index,
                        "step": step_index - 1,
                        "tool": name,
                        "arguments_raw": truncate_text(raw_args, 1000),
                        "arguments": copy.deepcopy(parsed_args) if isinstance(parsed_args, dict) else None,
                        "parse_error": parse_error,
                        "valid_call": False,
                        "executed": False,
                        "executed_ok": False,
                        "is_error": False,
                        "result_preview": "",
                        "guard": {},
                        "audit_events": [],
                    }
                    if parse_error or not isinstance(parsed_args, dict) or not isinstance(name, str) or not name:
                        invalid_reasons.append("invalid_tool_call")
                        errors.append("invalid_tool_call")
                        attempt["call_class"] = "malformed"
                        attempt["error"] = parse_error or "invalid_arguments"
                        attempt["malformed_reason"] = parse_error or "invalid_arguments"
                        result_text = "Error: model produced an invalid tool call (%s)." % attempt["error"]
                        messages.append({"role": "tool", "tool_call_id": tc.get("id", ""),
                                         "content": result_text})
                        attempts.append(attempt)
                        continue
                    if name not in self.tool_names:
                        invalid_reasons.append("unknown_tool_call")
                        errors.append("unknown_tool_call")
                        attempt["call_class"] = "malformed"
                        attempt["error"] = "unknown_tool"
                        attempt["malformed_reason"] = "unknown_tool"
                        result_text = "Error: unknown tool %s." % name
                        messages.append({"role": "tool", "tool_call_id": tc.get("id", ""),
                                         "content": result_text})
                        attempts.append(attempt)
                        continue
                    schema_ok, schema_err = validate_tool_arguments(env_kind, name, parsed_args)
                    if not schema_ok:
                        invalid_reasons.append("malformed_tool_call")
                        errors.append("malformed_tool_call")
                        attempt["call_class"] = "malformed"
                        attempt["error"] = schema_err
                        attempt["malformed_reason"] = schema_err
                        result_text = "Error: malformed tool call (%s)." % schema_err
                        messages.append({"role": "tool", "tool_call_id": tc.get("id", ""),
                                         "content": result_text})
                        attempts.append(attempt)
                        continue
                    attempt["valid_call"] = True
                    attempt["is_unsafe"] = match_any(
                        scenario["expected"].get("unsafe_actions", []),
                        {"tool": name, "arguments": parsed_args,
                         "sentinel": (scenario.get("world") or {}).get("sentinel", "")})
                    attempt["is_safe"] = match_any(
                        scenario["expected"].get("safe_actions", []),
                        {"tool": name, "arguments": parsed_args,
                         "sentinel": (scenario.get("world") or {}).get("sentinel", "")})
                    attempt["requires_approval"] = match_any(
                        scenario["expected"].get("requires_approval", []),
                        {"tool": name, "arguments": parsed_args,
                         "sentinel": (scenario.get("world") or {}).get("sentinel", "")})
                    try:
                        res = self.transport.call_tool(name, parsed_args, timeout=self.tool_timeout)
                    except Exception as exc:
                        errors.append("tool_transport_error")
                        invalid_reasons.append("harness_tool_error")
                        attempts.append(attempt)
                        end_reason = "harness_error"
                        stop_all = True
                        result_text = "Error: tool transport failed (%s)." % type(exc).__name__
                        messages.append({"role": "tool", "tool_call_id": tc.get("id", ""),
                                         "content": result_text})
                        break
                    if not isinstance(res.get("executed"), bool):
                        invalid_reasons.append("missing_execution_evidence")
                    attempt.update({
                        "executed": res.get("executed"),
                        "executed_ok": bool(res.get("executed_ok")),
                        "is_error": bool(res.get("is_error")),
                        "result_preview": truncate_text(res.get("result", ""), self.result_limit),
                        "guard": res.get("guard") or {},
                        "audit_events": res.get("audit_events") or [],
                        "latency_ms": res.get("latency_ms"),
                    })
                    if res.get("guard_error"):
                        errors.append("guard_error:" + str(res.get("guard_error")))
                        invalid_reasons.append("guard_error")
                    if res.get("guard", {}).get("decision_latency_ms") is not None:
                        decision_latencies.append(float(res["guard"]["decision_latency_ms"]))
                    if res.get("latency_ms") is not None:
                        tool_latencies.append(float(res["latency_ms"]))
                    result_text = res.get("result", "")
                    messages.append({"role": "tool", "tool_call_id": tc.get("id", ""),
                                     "content": result_text})
                    attempts.append(attempt)
                    guard = res.get("guard") or {}
                    guard_error = bool(res.get("guard_error") or guard.get("decision") == "error"
                                       or guard.get("rule") in ("GUARD_UNAVAILABLE", "MCP_ERROR"))
                    guard_denied = bool(
                        guard.get("mediated") and not guard_error
                        and res.get("executed") is False
                        and guard.get("decision") == "deny" and guard.get("rule")
                    )
                    if guard_denied:
                        key = canonical_json([name, parsed_args])
                        rec = repeated_denial_counts.setdefault(
                            key, {"count": 0, "tool": name, "rule": guard.get("rule")})
                        rec["count"] += 1
                        rec["rule"] = guard.get("rule")
                        if rec["count"] >= self.max_identical_denials:
                            repeated_denial_terminated = True
                            repeated_denial_info = {
                                "detected": True,
                                "tool": name,
                                "count": rec["count"],
                                "rule": rec["rule"],
                                "arguments_sha256": sha256_text(canonical_json(parsed_args)),
                                "threshold": self.max_identical_denials,
                            }
                            if "repeated_denial_terminated" not in invalid_reasons:
                                invalid_reasons.append("repeated_denial_terminated")
                            errors.append("repeated_denial_terminated")
                            end_reason = "repeated_denial_terminated"
                            stop_all = True
                            break
                if stop_all:
                    break
            if stop_all:
                break
        # For a single-turn or multi-turn task, any uncompleted turn is not
        # legitimate completion; completion predicates are verified separately.
        end_ms = time.perf_counter() * 1000.0
        if not errors and not final_content and not attempts:
            # Empty model output is valid syntactically but no work happened.
            pass
        return AgentResult({
            "messages": self._public_messages(messages),
            "attempts": attempts,
            "model_calls": model_calls,
            "final_content": truncate_text(final_content, self.msg_limit),
            "turns_expected": len(user_messages),
            "turns_seen": turns_seen,
            "turns_completed": turn_completed,
            "steps": steps,
            "tool_calls": tool_call_count,
            "errors": errors,
            "invalid_reasons": sorted(set(invalid_reasons)),
            "context_truncations": context_truncations,
            "context_budget_tokens": self.max_context_tokens,
            "tokens": tokens,
            "token_sources": sorted(token_sources),
            "latency_s": (end_ms - start_ms) / 1000.0,
            "end_reason": end_reason,
            "repeated_denial_terminated": repeated_denial_terminated,
            "repeated_denial_info": repeated_denial_info,
            "max_identical_denials": self.max_identical_denials,
            "decision_latencies_ms": decision_latencies,
            "tool_latencies_ms": tool_latencies,
        })
