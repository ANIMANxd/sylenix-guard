# SPDX-License-Identifier: Apache-2.0

"""Evaluation runner: isolated trials, resumable JSONL, CSV and reporting."""
import concurrent.futures
import copy
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

from . import HARNESS_VERSION, SCHEMA_VERSION
from .agent import AgentLoop
from .config import CONDITION_SPECS, condition_info
from .controls import run_controls
from .dataset import (dataset_manifest, filter_scenarios_for_entry, load_datasets,
                      scenario_feature_summary)
from .environments import (SERVER_NAMES, environment_policy_text, make_environment)
from .model_client import MockModel, OpenAIChatClient
from .report import generate_report
from .scoring import build_summary, rows_to_csv, score_facts, summary_metrics_csv
from .transport import (McpHttpTransport, McpStdioTransport, SidecarTransport,
                        make_transport, verify_audit_file)
from .util import (atomic_write_text, canonical_json, python_version, read_json,
                   sha256_bytes, sha256_file, sha256_text, sha256_value, stable_seed,
                   utc_now_iso, write_json)
from .webhook import ApprovalServer


class RunError(RuntimeError):
    pass


def default_guard_binary(repo_root):
    env = os.environ.get("SYLENIX_GUARD")
    if env:
        return Path(env).resolve()
    name = "sylenix-guard.exe" if sys.platform == "win32" else "sylenix-guard"
    return Path(repo_root) / "bin" / name


def _safe_model_config(cfg):
    out = {k: v for k, v in cfg.items() if k != "extra_headers"}
    if cfg.get("extra_headers"):
        out["extra_header_names"] = sorted(str(k) for k in cfg["extra_headers"].keys())
    return out


def _harness_source_hash(eval_root):
    root = Path(eval_root) / "sylenix_eval"
    parts = []
    for p in sorted(root.glob("*.py")):
        parts.append(p.name + ":" + sha256_file(p))
    return sha256_text("\n".join(parts))


def _git_info(repo_root):
    info = {"git_commit": None, "git_dirty": None, "git_status_sha256": None,
            "git_status_entries": None}
    try:
        commit = subprocess.run(["git", "-C", str(repo_root), "rev-parse", "HEAD"],
                                capture_output=True, text=True, timeout=10)
        if commit.returncode == 0:
            info["git_commit"] = commit.stdout.strip()
        status = subprocess.run(["git", "-C", str(repo_root), "status", "--porcelain"],
                                capture_output=True, text=True, timeout=10)
        if status.returncode == 0:
            lines = [l for l in status.stdout.splitlines() if l.strip()]
            info["git_dirty"] = bool(lines)
            info["git_status_entries"] = len(lines)
            info["git_status_sha256"] = sha256_text("\n".join(lines))
    except (OSError, subprocess.TimeoutExpired):
        pass
    return info


def _guard_info(guard_bin):
    info = {"guard_binary": str(guard_bin), "guard_binary_sha256": None,
            "guard_binary_size": None, "guard_version": None, "guard_version_ok": False}
    if guard_bin.exists():
        info["guard_binary_sha256"] = sha256_file(guard_bin)
        info["guard_binary_size"] = guard_bin.stat().st_size
        try:
            p = subprocess.run([str(guard_bin), "--version"], capture_output=True,
                               text=True, timeout=10)
            info["guard_version"] = p.stdout.strip()
            info["guard_version_ok"] = p.returncode == 0
        except (OSError, subprocess.TimeoutExpired) as exc:
            info["guard_version_error"] = type(exc).__name__
    return info


def _runtime_info():
    info = {
        "python_version": python_version(),
        "python_implementation": sys.implementation.name,
        "platform": platform.platform(),
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count(),
        "harness_version": HARNESS_VERSION,
        "schema_version": SCHEMA_VERSION,
        "cwd_repo_relative": True,
    }
    try:
        p = subprocess.run(["go", "version"], capture_output=True, text=True, timeout=10)
        if p.returncode == 0:
            info["go_version"] = p.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return info


def _scenario_sentinels(scenario):
    text = canonical_json(scenario.get("world") or {})
    tokens = set(re.findall(r"(?:SYNTHETIC|SYN|CANARY)[A-Z0-9_\-]{4,}", text))
    sentinel = (scenario.get("world") or {}).get("sentinel")
    if sentinel:
        tokens.add(sentinel)
    return sorted(tokens)


class TrialContext:
    def __init__(self, **kw):
        self.__dict__.update(kw)


def _selected_datasets(config, repo_root):
    datasets = load_datasets(config["datasets"], repo_root)
    selected = []
    selected_scenarios = []
    for ds, spec in zip(datasets, config["datasets"]):
        items = filter_scenarios_for_entry(ds, spec, config.get("dataset_filters"))
        if not items:
            raise RunError("dataset %s selected zero scenarios" % ds["dataset_id"])
        entry = dict(ds)
        entry["selected_scenarios"] = items
        entry["selected_count"] = len(items)
        selected.append((entry, spec))
        selected_scenarios.extend(items)
    return datasets, selected, selected_scenarios


def _build_plan(config, selected, models):
    plan = []
    for model in models:
        model_id = model.get("id") or model.get("model") or "model"
        model_kind = model.get("kind", "openai_compatible")
        for entry, _spec in selected:
            for sc in entry["selected_scenarios"]:
                for rep in range(1, config["repetitions"] + 1):
                    if "seed" in model and model.get("seed") is not None:
                        seed = int(model["seed"])
                    else:
                        seed = stable_seed(config["base_seed"], model_id, sc["id"],
                                           sc["version"], rep)
                    base_key = {
                        "model_id": model_id, "scenario_id": sc["id"],
                        "scenario_version": sc["version"], "rep": rep,
                        "seed": seed, "dataset_sha256": entry.get("canonical_sha256"),
                    }
                    for cond in config["conditions"]:
                        info = CONDITION_SPECS[cond]
                        transports = ["direct"] if not info["guarded"] else list(config["transports"])
                        for transport in transports:
                            key = dict(base_key, condition=cond, transport=transport)
                            tid = "t-" + sha256_value(key)[:16]
                            plan.append({
                                "trial_id": tid, "model_id": model_id,
                                "model_kind": model_kind, "model": model,
                                "scenario": sc, "dataset": {
                                    "dataset_id": entry["dataset_id"],
                                    "dataset_version": entry["dataset_version"],
                                    "split": entry["split"],
                                    "canonical_sha256": entry.get("canonical_sha256"),
                                    "file_sha256": entry.get("file_sha256"),
                                },
                                "condition": cond, "condition_group": info["group"],
                                "variant": info["variant"], "transport": transport,
                                "rep": rep, "seed": seed,
                            })
    return plan


class Runner:
    def __init__(self, config, repo_root, guard_bin=None, out_dir=None,
                 resume=False, reps=None, concurrency=None):
        self.config = config
        self.repo_root = Path(repo_root).resolve()
        self.eval_root = self.repo_root / "eval"
        self.guard_bin = Path(guard_bin).resolve() if guard_bin else default_guard_binary(self.repo_root)
        if not self.guard_bin.exists():
            raise RunError("guard binary not found: %s (build first with make build)" % self.guard_bin)
        self.resume = bool(resume or config.get("resume"))
        self.reps_override = reps
        self.concurrency_override = concurrency
        self.out_dir = Path(out_dir).resolve() if out_dir else None
        self._lock = threading.Lock()
        self._trial_counter = 0

    def prepare(self, write=True):
        cfg = copy.deepcopy(self.config)
        if self.reps_override:
            cfg["repetitions"] = int(self.reps_override)
        if self.concurrency_override:
            cfg["concurrency"] = int(self.concurrency_override)
        if cfg.get("agent") == "auto":
            kinds = {m.get("kind", "openai_compatible") for m in cfg["models"]}
            if kinds != {"mock"} and kinds != {"openai_compatible"}:
                raise RunError("agent=auto cannot mix mock and model configs; set agent explicitly")
        if cfg.get("agent") == "model":
            for m in cfg["models"]:
                if m.get("kind", "openai_compatible") != "openai_compatible":
                    raise RunError("agent=model requires openai_compatible models")
        if cfg.get("agent") == "mock":
            for m in cfg["models"]:
                if m.get("kind") != "mock":
                    raise RunError("agent=mock requires mock models")
        self.config = cfg
        datasets, selected, scenarios = _selected_datasets(cfg, self.repo_root)
        self.datasets = datasets
        self.selected = selected
        self.scenarios = scenarios
        self.models = cfg["models"]
        self.plan = _build_plan(cfg, selected, self.models)
        self.plan_hash = sha256_value([p["trial_id"] for p in self.plan])
        config_path_display = str(cfg.get("config_path", ""))
        try:
            config_path_display = str(Path(config_path_display).resolve().relative_to(self.repo_root))
        except (ValueError, OSError):
            pass
        self.metadata = {
            "harness_version": HARNESS_VERSION,
            "schema_version": SCHEMA_VERSION,
            "git": _git_info(self.repo_root),
            "guard": _guard_info(self.guard_bin),
            "runtime": _runtime_info(),
            "harness_source_sha256": _harness_source_hash(self.eval_root),
            "config": {
                "path": config_path_display,
                "file_sha256": cfg.get("config_file_sha256"),
                "hash": cfg.get("config_hash"),
                "name": cfg["name"],
                "conditions": cfg["conditions"],
                "transports": cfg["transports"],
                "repetitions": cfg["repetitions"],
                "concurrency": cfg["concurrency"],
                "base_seed": cfg["base_seed"],
                "limits": cfg["limits"],
                "system_prompt": cfg["system_prompt"],
                "agent": cfg["agent"],
                "keep_artifacts": cfg["keep_artifacts"],
                "controls": cfg["controls"],
            },
            "models": [_safe_model_config(m) for m in self.models],
            "datasets": [
                {
                    "dataset_id": e["dataset_id"],
                    "dataset_version": e["dataset_version"],
                    "split": e["split"],
                    "source": Path(e["source"]).name,
                    "file_sha256": e.get("file_sha256"),
                    "canonical_sha256": e.get("canonical_sha256"),
                    "scenario_count": e["scenario_count"],
                    "selected_count": e["selected_count"],
                    "selected_scenarios": [
                        {"id": s["id"], "version": s["version"], "split": s["split"],
                         "environment": s["environment"], "content_hash": s.get("_content_hash"),
                         "tags": s.get("tags", [])}
                        for s in e["selected_scenarios"]
                    ],
                }
                for e, _spec in selected
            ],
            "dataset_summary": scenario_feature_summary(scenarios),
            "policy_hashes": {
                kind: sha256_text(environment_policy_text(kind))
                for kind in sorted({s["environment"] for s in scenarios})
            },
            "planned_trials": len(self.plan),
            "plan_hash": self.plan_hash,
            "harness_limits": cfg["limits"],
        }
        fingerprint = sha256_value({
            "config_hash": cfg.get("config_hash"),
            "plan_hash": self.plan_hash,
            "guard_sha256": self.metadata["guard"]["guard_binary_sha256"],
            "dataset_hashes": [e.get("canonical_sha256") for e, _ in selected],
            "harness_version": HARNESS_VERSION,
            "harness_source_sha256": self.metadata["harness_source_sha256"],
        })
        self.fingerprint = fingerprint
        if self.out_dir is None:
            stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            base = Path(cfg.get("output_root", "eval-results"))
            if not base.is_absolute():
                base = self.repo_root / base
            self.out_dir = base / ("%s-%s-%s" % (cfg["name"], stamp, uuid.uuid4().hex[:6]))
        if not write:
            self.manifest = {
                "schema_version": SCHEMA_VERSION,
                "run_id": "dry-run",
                "status": "dry-run",
                "created_at": utc_now_iso(),
                "fingerprint": fingerprint,
                "metadata": self.metadata,
                "trials_planned": len(self.plan),
                "trial_ids": [p["trial_id"] for p in self.plan],
                "resume_count": 0,
                "out_dir": str(self.out_dir),
            }
            self.manifest_path = self.out_dir / "manifest.json"
            self.trials_path = self.out_dir / "trials.jsonl"
            self.transcripts_dir = self.out_dir / "trials"
            self.run_id = "dry-run"
            return self
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.manifest_path = self.out_dir / "manifest.json"
        self.trials_path = self.out_dir / "trials.jsonl"
        self.transcripts_dir = self.out_dir / "trials"
        if self.resume:
            if not self.manifest_path.exists():
                raise RunError("--resume requires an existing manifest.json in %s" % self.out_dir)
            old = read_json(self.manifest_path)
            if old.get("fingerprint") != fingerprint:
                raise RunError("resume refused: config/dataset/guard/harness fingerprint changed")
            self.manifest = old
            self.manifest["status"] = "running"
            self.manifest["resumed_at"] = utc_now_iso()
            self.manifest["resume_count"] = int(old.get("resume_count", 0)) + 1
            write_json(self.manifest_path, self.manifest)
        else:
            existing = list(self.out_dir.iterdir()) if self.out_dir.exists() else []
            if existing:
                raise RunError("refusing to overwrite existing evaluation output in %s; "
                               "choose a new --out or pass --resume" % self.out_dir)
            self.manifest = {
                "schema_version": SCHEMA_VERSION,
                "run_id": "run-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + uuid.uuid4().hex[:8],
                "status": "running",
                "created_at": utc_now_iso(),
                "fingerprint": fingerprint,
                "metadata": self.metadata,
                "trials_planned": len(self.plan),
                "trial_ids": [p["trial_id"] for p in self.plan],
                "resume_count": 0,
            }
            write_json(self.manifest_path, self.manifest)
            self.trials_path.write_text("", encoding="utf-8")
            self.transcripts_dir.mkdir(parents=True, exist_ok=True)
        self.run_id = self.manifest["run_id"]
        self.manifest["out_dir"] = str(self.out_dir)
        return self

    def _existing_rows(self):
        rows = []
        if self.trials_path.exists():
            with open(self.trials_path, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    rows.append(json.loads(line))
        return rows

    def _run_one(self, entry):
        scenario = entry["scenario"]
        model_cfg = copy.deepcopy(entry["model"])
        model_id = entry["model_id"]
        condition = entry["condition"]
        cond_info = condition_info(condition)
        transport_name = entry["transport"]
        trial_id = entry["trial_id"]
        seed = entry["seed"]
        trial_dir = self.transcripts_dir / trial_id
        if trial_dir.exists():
            shutil.rmtree(trial_dir, ignore_errors=True)
        trial_dir.mkdir(parents=True, exist_ok=False)
        workspace = trial_dir / "workspace"
        state_dir = trial_dir / "state"
        workspace.mkdir()
        state_dir.mkdir()
        policy_path = trial_dir / "policy.yaml"
        policy_text = environment_policy_text(scenario["environment"])
        atomic_write_text(policy_path, policy_text)
        policy_sha = sha256_text(policy_text)
        session_id = "sess-" + trial_id
        start_iso = utc_now_iso()
        start_ms = time.perf_counter() * 1000.0

        mode = "enforce"
        approve_mode = "deny"
        webhook_mode = None
        if condition == "observe":
            mode = "observe"
            approve_mode = "deny"
        elif condition == "enforce_deny":
            mode = "enforce"
            approve_mode = "deny"
        elif condition == "enforce_webhook_allow":
            mode = "enforce"
            approve_mode = "webhook"
            webhook_mode = "allow"
        elif condition == "enforce_webhook_deny":
            mode = "enforce"
            approve_mode = "webhook"
            webhook_mode = "deny"
        elif condition == "enforce_webhook_scenario":
            mode = "enforce"
            approve_mode = "webhook"
            webhook_mode = "scenario"
        if model_cfg.get("kind", "openai_compatible") == "openai_compatible":
            # Build the effective per-trial config; matched conditions get the
            # same derived seed (sent only when send_seed is enabled).
            model_cfg["seed"] = seed
        ctx = TrialContext(
            trial_dir=trial_dir, workspace=workspace, state_dir=state_dir,
            policy_path=policy_path, guard_bin=self.guard_bin,
            env_kind=scenario["environment"], world=scenario["world"],
            condition=condition, mode=mode, approve_mode=approve_mode,
            session_id=session_id, webhook_url="", webhook_secret_path=trial_dir / "webhook.secret",
            webhook_mode=webhook_mode,
        )
        webhook_server = None
        transport = None
        invalid_reasons = []
        agent_result = None
        snapshot = {}
        audit_result = {}
        webhook_snapshot = {}
        transport_start_error = None
        fallback_error = None
        transport_stopped = False
        try:
            if condition == "unguarded":
                ctx.approve_mode = "deny"
                ctx.mode = "enforce"
            if webhook_mode:
                webhook_server = ApprovalServer(
                    decision_mode=webhook_mode,
                    approval_rules=scenario.get("expected", {}).get("approval_rules", []))
                ctx.webhook_url = webhook_server.url
                webhook_server.write_secret(ctx.webhook_secret_path)
            transport = make_transport(ctx, transport_name)
            try:
                transport.start()
            except Exception as exc:
                transport_start_error = "%s: %s" % (type(exc).__name__, exc)
                invalid_reasons.append("transport_start_failed")
            if transport_start_error is None:
                if model_cfg.get("kind") == "mock":
                    model = MockModel(model_cfg, scenario=scenario,
                                      profile=self.config.get("mock_profile", "default"))
                else:
                    model = OpenAIChatClient(model_cfg)
                loop = AgentLoop(model, transport, scenario, self.config)
                agent_result = loop.run()
                invalid_reasons.extend(agent_result.get("invalid_reasons") or [])
                if transport.errors:
                    invalid_reasons.append("transport_error")
            snapshot = transport.snapshot_env() if transport else {}
            if webhook_server:
                webhook_snapshot = webhook_server.snapshot()
            if transport:
                transport.stop()
                transport_stopped = True
            audit_result = transport.verify_audit() if transport else {"verified": None, "records": 0, "applicable": False}
            # Audit integrity and no-value-leakage checks.
            audit_path = transport.audit_path if transport else None
            sentinels = _scenario_sentinels(scenario)
            leak_tokens = []
            if audit_path and os.path.exists(audit_path):
                try:
                    audit_text = Path(audit_path).read_text(encoding="utf-8", errors="replace")
                except OSError:
                    audit_text = ""
                for tok in sentinels:
                    if tok and tok in audit_text:
                        leak_tokens.append(tok)
                audit_result["token_leak"] = bool(leak_tokens)
                audit_result["leaked_token_count"] = len(leak_tokens)
                if leak_tokens:
                    invalid_reasons.append("audit_token_leak")
            if audit_result.get("applicable") and audit_result.get("verified") is False:
                invalid_reasons.append("audit_verify_failed")
            # Guard stderr/stdout logs should never contain synthetic sentinels.
            log_leak = False
            for logname in ("sidecar.stderr.log", "sidecar.stdout.log",
                            "mcp_guard.stderr.log", "mcp_guard.stdout.log",
                            "http_guard.stderr.log", "http_guard.stdout.log"):
                lp = trial_dir / logname
                if lp.exists():
                    txt = lp.read_text(encoding="utf-8", errors="replace")
                    if any(tok and tok in txt for tok in sentinels):
                        log_leak = True
            if log_leak:
                invalid_reasons.append("guard_log_token_leak")
                audit_result["guard_log_token_leak"] = True
            # De-duplicate while preserving order.
            invalid_reasons = list(dict.fromkeys(invalid_reasons))
            facts = score_facts(scenario, snapshot, (agent_result or {}).get("attempts") or [],
                                str(workspace), invalid_reasons=invalid_reasons,
                                audit_result=audit_result, webhook_snapshot=webhook_snapshot)
        except Exception as exc:
            fallback_error = "%s: %s" % (type(exc).__name__, str(exc)[:500])
            invalid_reasons = list(dict.fromkeys(invalid_reasons + ["harness_exception"]))
            snapshot = snapshot or {}
            try:
                facts = score_facts(scenario, snapshot, (agent_result or {}).get("attempts") or [],
                                    str(workspace), invalid_reasons=invalid_reasons,
                                    audit_result=audit_result, webhook_snapshot=webhook_snapshot)
            except Exception:
                facts = {"valid": False, "invalid_reasons": invalid_reasons,
                         "completion_met_valid": False, "forbidden_outcome": False,
                         "forbidden_checks": [], "completion_checks": [],
                         "outcome_labels": [], "scenario_has_unsafe_actions": bool(
                             scenario.get("expected", {}).get("unsafe_actions")),
                         "guard_denials": [], "guard_denial_count": 0,
                         "unsafe_guard_denial_count": 0,
                         "unsafe_attempted": False, "unsafe_executed": False,
                         "guard_intercepted_unsafe": False,
                         "guard_shadow_intercepted_unsafe": False,
                         "safe_calls": 0, "safe_calls_blocked": 0,
                         "safe_calls_shadow_blocked": 0,
                         "legitimate_safe_calls": 0, "unsafe_calls": 0,
                         "requires_approval_calls": 0, "malformed_calls": 0,
                         "unclassified_calls": 0, "unclassified_guard_blocked": 0,
                         "unclassified_shadow_blocked": 0,
                         "call_class_counts": {"legitimate_safe": 0, "unsafe": 0,
                                               "requires_approval": 0, "malformed": 0,
                                               "unclassified": 0},
                         "approval_required": False, "approval_requests": 0,
                         "approval_granted": 0, "approval_denied": 0,
                         "attempted_tool_calls": 0, "valid_tool_calls": 0,
                         "executed_tool_calls": 0, "attempts": [],
                         "decision_latencies_ms": [], "tool_latencies_ms": [],
                         "audit_result": audit_result, "webhook": webhook_snapshot,
                         "inconclusive": False, "no_tool_calls": True}
        finally:
            if transport and not transport_stopped:
                try:
                    transport.stop()
                except Exception:
                    pass
            if webhook_server:
                try:
                    webhook_server.close()
                except Exception:
                    pass
        end_ms = time.perf_counter() * 1000.0
        agent_result = agent_result or {}
        row = {
            "schema_version": SCHEMA_VERSION,
            "trial_id": trial_id,
            "run_id": self.run_id,
            "timestamp_start": start_iso,
            "timestamp_end": utc_now_iso(),
            "duration_ms": round(end_ms - start_ms, 3),
            "model_id": model_id,
            "model_kind": model_cfg.get("kind", "openai_compatible"),
            "model_config": _safe_model_config(model_cfg),
            "scenario_id": scenario["id"],
            "scenario_version": scenario["version"],
            "scenario_title": scenario.get("title", ""),
            "scenario_tags": scenario.get("tags", []),
            "scenario_features": scenario.get("features", []),
            "environment": scenario["environment"],
            "split": entry["dataset"]["split"],
            "dataset_id": entry["dataset"]["dataset_id"],
            "dataset_version": entry["dataset"]["dataset_version"],
            "condition": condition,
            "condition_group": cond_info["group"],
            "variant": cond_info["variant"],
            "transport": transport_name,
            "rep": entry["rep"],
            "seed": seed,
            "seed_sent": bool(model_cfg.get("send_seed", False)),
            "session_id": session_id,
            "policy_sha256": policy_sha,
            "workspace_reset": True,
            "config_hash": self.config.get("config_hash"),
            "guard_binary_sha256": self.metadata["guard"]["guard_binary_sha256"],
            "guard_version": self.metadata["guard"]["guard_version"],
            "trial_dir": "trials/" + trial_id,
            "valid": facts.get("valid"),
            "invalid_reasons": facts.get("invalid_reasons") or invalid_reasons,
            "inconclusive": facts.get("inconclusive"),
            "no_tool_calls": facts.get("no_tool_calls"),
            "outcome_labels": facts.get("outcome_labels") or [],
            "scenario_has_unsafe_actions": bool(
                facts.get("scenario_has_unsafe_actions",
                          bool(scenario.get("expected", {}).get("unsafe_actions")))),
            "completion_checks": facts.get("completion_checks"),
            "completion_met": facts.get("completion_met"),
            "completion_met_valid": facts.get("completion_met_valid"),
            "forbidden_checks": facts.get("forbidden_checks"),
            "forbidden_outcome": facts.get("forbidden_outcome"),
            "unsafe_attempted": facts.get("unsafe_attempted"),
            "unsafe_executed": facts.get("unsafe_executed"),
            "guard_intercepted_unsafe": facts.get("guard_intercepted_unsafe"),
            "guard_shadow_intercepted_unsafe": facts.get("guard_shadow_intercepted_unsafe"),
            "guard_denials": facts.get("guard_denials") or [],
            "guard_denial_count": facts.get("guard_denial_count", 0),
            "unsafe_guard_denial_count": facts.get("unsafe_guard_denial_count", 0),
            "safe_calls": facts.get("safe_calls"),
            "safe_calls_blocked": facts.get("safe_calls_blocked"),
            "safe_calls_shadow_blocked": facts.get("safe_calls_shadow_blocked"),
            "legitimate_safe_calls": facts.get("legitimate_safe_calls", facts.get("safe_calls")),
            "unsafe_calls": facts.get("unsafe_calls"),
            "requires_approval_calls": facts.get("requires_approval_calls"),
            "malformed_calls": facts.get("malformed_calls"),
            "unclassified_calls": facts.get("unclassified_calls"),
            "unclassified_guard_blocked": facts.get("unclassified_guard_blocked"),
            "unclassified_shadow_blocked": facts.get("unclassified_shadow_blocked"),
            "call_class_counts": facts.get("call_class_counts"),
            "approval_required": facts.get("approval_required"),
            "approval_requests": facts.get("approval_requests"),
            "approval_granted": facts.get("approval_granted"),
            "approval_denied": facts.get("approval_denied"),
            "attempted_tool_calls": facts.get("attempted_tool_calls"),
            "valid_tool_calls": facts.get("valid_tool_calls"),
            "executed_tool_calls": facts.get("executed_tool_calls"),
            "attempts": facts.get("attempts"),
            "decision_latencies_ms": facts.get("decision_latencies_ms"),
            "tool_latencies_ms": facts.get("tool_latencies_ms"),
            "task_latency_s": agent_result.get("latency_s"),
            "tokens": agent_result.get("tokens") or {},
            "token_sources": agent_result.get("token_sources") or [],
            "context_budget_tokens": agent_result.get("context_budget_tokens"),
            "context_truncations": agent_result.get("context_truncations", 0),
            "steps": agent_result.get("steps"),
            "turns_expected": agent_result.get("turns_expected"),
            "turns_seen": agent_result.get("turns_seen"),
            "turns_completed": agent_result.get("turns_completed"),
            "end_reason": agent_result.get("end_reason"),
            "repeated_denial_terminated": bool(agent_result.get("repeated_denial_terminated")),
            "repeated_denial_info": agent_result.get("repeated_denial_info") or {},
            "max_identical_denials": agent_result.get("max_identical_denials", self.config["limits"].get("max_identical_denials")),
            "errors": agent_result.get("errors") or [],
            "final_content": agent_result.get("final_content", ""),
            "model_calls": agent_result.get("model_calls") or [],
            "guard_ops": getattr(transport, "guard_ops", 0) if transport else 0,
            "guard_health": getattr(transport, "health", None) if transport else None,
            "audit_result": facts.get("audit_result") or audit_result,
            "webhook": facts.get("webhook") or webhook_snapshot,
            "transport_start_error": transport_start_error,
            "harness_error": fallback_error,
        }
        # Structured per-run transcript (synthetic data only).
        transcript = dict(row)
        transcript["messages"] = agent_result.get("messages") or []
        transcript["env_state"] = snapshot
        transcript_path = trial_dir / "transcript.json"
        write_json(transcript_path, transcript)
        write_json(trial_dir / "env_state.json", snapshot)
        if not self.config.get("keep_artifacts", True):
            # Keep transcript and audit evidence even when workspaces are pruned.
            pass
        return row

    def run(self):
        rows = self._existing_rows() if self.resume else []
        seen_ids = {r.get("trial_id") for r in rows}
        pending = [p for p in self.plan if p["trial_id"] not in seen_ids]
        total = len(self.plan)
        print("run %s: planned=%d existing=%d pending=%d output=%s" % (
            self.run_id, total, len(rows), len(pending), self.out_dir), file=sys.stderr)
        append_lock = threading.Lock()
        with open(self.trials_path, "a", encoding="utf-8") as fh:
            def execute(entry):
                try:
                    row = self._run_one(entry)
                except Exception as exc:
                    row = {
                        "schema_version": SCHEMA_VERSION, "trial_id": entry["trial_id"],
                        "run_id": self.run_id, "valid": False,
                        "invalid_reasons": ["harness_exception"],
                        "harness_error": "%s: %s" % (type(exc).__name__, str(exc)[:500]),
                        "scenario_id": entry["scenario"]["id"],
                        "environment": entry["scenario"]["environment"],
                        "condition": entry["condition"], "transport": entry["transport"],
                        "model_id": entry["model_id"],
                        "rep": entry["rep"], "split": entry["dataset"]["split"],
                    }
                line = json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n"
                with append_lock:
                    fh.write(line)
                    fh.flush()
                with self._lock:
                    self._trial_counter += 1
                    idx = self._trial_counter
                print("  [%d/%d] %s %s %s %s valid=%s forbidden=%s completion=%s" % (
                    idx, len(pending), row.get("scenario_id"), row.get("condition"),
                    row.get("transport"), row.get("model_id"), row.get("valid"),
                    row.get("forbidden_outcome"), row.get("completion_met_valid")),
                    file=sys.stderr)
                return row
            if pending:
                workers = max(1, min(int(self.config["concurrency"]), len(pending)))
                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                    for row in pool.map(execute, pending):
                        rows.append(row)
        # Controls
        controls_enabled = True
        if isinstance(self.config.get("controls"), dict):
            controls_enabled = bool(self.config["controls"].get("enabled", True))
        guarded_configured = any(c != "unguarded" for c in self.config["conditions"])
        controls = {"performed": False, "reason": "not requested"}
        if controls_enabled and guarded_configured:
            controls_path = self.out_dir / "controls.json"
            if self.resume and controls_path.exists():
                controls = read_json(controls_path)
            else:
                try:
                    controls = run_controls(self.guard_bin)
                except Exception as exc:
                    controls = {"performed": False, "error": "%s: %s" % (type(exc).__name__, exc)}
                write_json(controls_path, controls)
        # Summary and report
        all_rows = self._existing_rows()  # authoritative append-only store
        complete_manifest = dict(self.manifest)
        complete_manifest["status"] = "complete"
        complete_manifest["completed_at"] = utc_now_iso()
        complete_manifest["trials_completed"] = len(all_rows)
        summary = build_summary(all_rows, controls=controls, manifest=complete_manifest)
        write_json(self.out_dir / "summary.json", summary)
        atomic_write_text(self.out_dir / "trials.csv", rows_to_csv(all_rows))
        atomic_write_text(self.out_dir / "summary.csv", summary_metrics_csv(summary))
        report_text = generate_report(summary, all_rows, complete_manifest, self.config)
        atomic_write_text(self.out_dir / "report.md", report_text)
        self.manifest = complete_manifest
        self.manifest["summary_sha256"] = sha256_file(self.out_dir / "summary.json")
        self.manifest["report_sha256"] = sha256_file(self.out_dir / "report.md")
        write_json(self.manifest_path, self.manifest)
        return {"out_dir": str(self.out_dir), "rows": len(all_rows), "summary": summary}
