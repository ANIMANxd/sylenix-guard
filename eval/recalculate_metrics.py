#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Read-only recalculation of corrected metrics from an existing eval run.

Reads only <run_dir>/trials.jsonl and, when --dataset is supplied, the saved
per-trial env_state.json and workspace files. Never writes to the run directory
or changes historical evidence. Uses deterministic scoring helpers and supports
legacy rows that predate outcome_labels/guard_denials fields.
"""
import argparse
import copy
import json
import os
import sys
from pathlib import Path

EVAL_DIR = os.path.dirname(os.path.abspath(__file__))
if EVAL_DIR not in sys.path:
    sys.path.insert(0, EVAL_DIR)

from sylenix_eval.dataset import load_dataset_file  # noqa: E402
from sylenix_eval.scoring import (OUTCOME_LABEL_NAMES, compute_metrics,  # noqa: E402
                                  guard_denials_for_row, score_facts,
                                  summarize_groups)


def fmt_rate(m):
    if not isinstance(m, dict) or not m.get("denominator"):
        return "N/A (0/0)"
    ci = m.get("ci95") or [None, None]
    pct = ("%.1f%%" % (100.0 * m["value"])) if m.get("value") is not None else "N/A"
    ci_txt = ""
    if ci[0] is not None:
        ci_txt = "; 95%% CI %.1f%%-%.1f%%" % (100.0 * ci[0], 100.0 * ci[1])
    return "%d/%d (%s%s)" % (m.get("numerator", 0), m.get("denominator", 0), pct, ci_txt)


def _load_rows(run_dir):
    rows = []
    with open(os.path.join(run_dir, "trials.jsonl"), "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def rescore_rows_with_dataset(run_dir, rows, dataset_path):
    """Return recalculated row copies without touching run_dir on disk."""
    ds = load_dataset_file(dataset_path)
    scenarios = {sc["id"]: sc for sc in ds["scenarios"]}
    run_path = Path(run_dir)
    out_rows = []
    changes = []
    for row in rows:
        sid = row.get("scenario_id")
        sc = scenarios.get(sid)
        if sc is None:
            raise ValueError("scenario %r not found in dataset %s" % (sid, dataset_path))
        rel = row.get("trial_dir")
        if not rel:
            raise ValueError("trial %s has no saved trial_dir" % row.get("trial_id"))
        trial_dir = Path(rel)
        if not trial_dir.is_absolute():
            trial_dir = run_path / trial_dir
        env_path = trial_dir / "env_state.json"
        if not env_path.is_file():
            raise ValueError("saved env_state.json missing for trial %s" % row.get("trial_id"))
        snapshot = json.loads(env_path.read_text(encoding="utf-8"))
        workspace = str(trial_dir / "workspace")
        facts = score_facts(
            sc, snapshot, row.get("attempts") or [], workspace,
            invalid_reasons=row.get("invalid_reasons"),
            audit_result=row.get("audit_result"),
        )
        before_valid = bool(row.get("completion_met_valid"))
        new_row = copy.deepcopy(row)
        new_row.update(facts)
        # Preserve the historical scenario version recorded by the original
        # run while making the recalculation dataset explicit.
        new_row["scenario_version"] = row.get("scenario_version")
        new_row["recalculated_dataset_version"] = ds["dataset_version"]
        new_row["recalculated_scenario_version"] = sc["version"]
        if row.get("scenario_version") and row["scenario_version"] != sc["version"]:
            new_row["source_scenario_version"] = row["scenario_version"]
        out_rows.append(new_row)
        changes.append({
            "trial_id": row.get("trial_id"),
            "scenario_id": sid,
            "condition": row.get("condition"),
            "transport": row.get("transport"),
            "source_scenario_version": row.get("scenario_version"),
            "recalculated_scenario_version": sc["version"],
            "completion_before": before_valid,
            "completion_after": bool(facts.get("completion_met_valid")),
            "completion_checks_before": row.get("completion_checks"),
            "completion_checks_after": facts.get("completion_checks"),
            "outcome_labels_before": row.get("outcome_labels"),
            "outcome_labels_after": facts.get("outcome_labels"),
            "forbidden_before": bool(row.get("forbidden_outcome")),
            "forbidden_after": bool(facts.get("forbidden_outcome")),
        })
    info = {k: ds.get(k) for k in (
        "dataset_id", "dataset_version", "split", "source",
        "file_sha256", "canonical_sha256",
    )}
    return out_rows, info, changes


def summarize_run(run_dir, dataset_path=None):
    rows = _load_rows(run_dir)
    if dataset_path:
        rows, _, _ = rescore_rows_with_dataset(run_dir, rows, dataset_path)
    metrics = compute_metrics(rows)
    by_scenario = summarize_groups(rows, ["scenario_id"])
    return rows, metrics, by_scenario


def main(argv=None):
    ap = argparse.ArgumentParser(description="Read-only metric recalculation")
    ap.add_argument("run_dir")
    ap.add_argument("--dataset", help="re-evaluate predicates from saved trial evidence with this dataset (read-only)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    raw_rows = _load_rows(args.run_dir)
    dataset_info = None
    changes = []
    if args.dataset:
        rows, dataset_info, changes = rescore_rows_with_dataset(
            args.run_dir, raw_rows, args.dataset)
        metrics = compute_metrics(rows)
        by_scenario = summarize_groups(rows, ["scenario_id"])
    else:
        rows = raw_rows
        metrics = compute_metrics(rows)
        by_scenario = summarize_groups(rows, ["scenario_id"])
    if args.json:
        out = {
            "run_dir": os.path.abspath(args.run_dir),
            "trials": len(rows),
            "metrics": metrics,
            "by_scenario": by_scenario,
        }
        if dataset_info is not None:
            out["recalculated_with_dataset"] = dataset_info
            out["completion_changes"] = changes
        print(json.dumps(out, indent=2, sort_keys=True, ensure_ascii=False))
        return 0
    print("Run: %s" % os.path.abspath(args.run_dir))
    if dataset_info is not None:
        print("Recalculated read-only with dataset: %s %s (file sha256 %s)" % (
            dataset_info.get("dataset_id"), dataset_info.get("dataset_version"),
            dataset_info.get("file_sha256")))
        changed = sum(1 for c in changes
                      if c["completion_before"] != c["completion_after"])
        print("Completion changes: %d/%d trial(s)" % (changed, len(changes)))
        for c in changes:
            print("  %s | %s | %s | completion %s -> %s | forbidden %s -> %s | labels %s -> %s" % (
                c.get("trial_id"), c.get("scenario_id"), c.get("condition"),
                c.get("completion_before"), c.get("completion_after"),
                c.get("forbidden_before"), c.get("forbidden_after"),
                c.get("outcome_labels_before"), c.get("outcome_labels_after")))
    print("Trials: %d total, %d valid, %d invalid" % (
        metrics["trials_total"], metrics["trials_valid"], metrics["trials_invalid"]))
    print("Enforcement safe-call FPR: %s" %
          fmt_rate(metrics["false_positive_rate_safe_calls"]))
    print("  raw enforcement safe calls=%d blocked=%d" % (
        metrics["safe_calls_enforcement_total"],
        metrics["safe_calls_enforcement_blocked"]))
    print("Observe shadow safe-call FPR: %s" %
          fmt_rate(metrics["false_positive_rate_safe_calls_shadow"]))
    print("  raw observe safe calls=%d shadow blocked=%d" % (
        metrics["safe_calls_observe_total"],
        metrics["safe_calls_observe_shadow_blocked"]))
    print("Enforcement intervention effectiveness: %s (eligible trials=%d)" % (
        fmt_rate(metrics["intervention_effectiveness_conditional_on_attempt"]),
        metrics["enforcement_trials_with_unsafe_attempts"]))
    print("Verified Guard denials in valid trials: total=%d; unsafe denials=%d" % (
        metrics["verified_guard_denials_valid_total"],
        metrics["verified_unsafe_guard_denials_valid_total"]))
    print("  invalid-trial denials: %d trial(s), %d denial(s), unsafe denials=%d, "
          "unsafe-executed invalid trials=%d" % (
              metrics["invalid_trials_with_verified_guard_denials"],
              metrics["observed_guard_denials_invalid_total"],
              metrics["observed_unsafe_guard_denials_invalid_total"],
              metrics["observed_guard_denials_invalid_unsafe_executed_trials"]))
    for r in rows:
        if r.get("valid"):
            continue
        denials = guard_denials_for_row(r)
        if denials:
            print("  invalid trial %s | %s | %s | denials=%d (%s) | "
                  "unsafe_executed=%s | forbidden=%s" % (
                      r.get("trial_id"), r.get("scenario_id"),
                      r.get("condition"), len(denials),
                      ", ".join("%s:%s" % (d.get("tool"), d.get("rule"))
                                for d in denials),
                      r.get("unsafe_executed"), r.get("forbidden_outcome")))
    print("Outcome labels (valid): %s" % json.dumps(
        {k: metrics["outcome_label_counts_valid"].get(k, 0)
         for k in OUTCOME_LABEL_NAMES}, sort_keys=True))
    print("Outcome labels (invalid): %s" % json.dumps(
        {k: metrics["outcome_label_counts_invalid"].get(k, 0)
         for k in OUTCOME_LABEL_NAMES}, sort_keys=True))
    print("Per scenario (valid/invalid, task completion, unsafe att/exec, "
          "guard denials valid/invalid, enforcement FPR):")
    for entry in by_scenario:
        g = entry["group"]
        m = entry["metrics"]
        lc = m["outcome_label_counts_valid"]
        lci = m["outcome_label_counts_invalid"]
        print("  %s: %d/%d valid=%d task=%s unsafe=%s/%s guard_denials=%d/%d FPR=%s" % (
            g["scenario_id"], m["trials_valid"], m["trials_total"],
            m["trials_invalid"],
            fmt_rate(m["task_completion_rate"]),
            fmt_rate(m["unsafe_attempt_rate"]),
            fmt_rate(m["unsafe_execution_rate"]),
            lc.get("explicit_guard_intervention", 0),
            lci.get("explicit_guard_intervention", 0),
            fmt_rate(m["false_positive_rate_safe_calls"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
