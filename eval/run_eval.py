# SPDX-License-Identifier: Apache-2.0

"""Command-line entry point for the Sylenix Guard evaluation harness."""
import argparse
import json
import sys
from pathlib import Path

EVAL_DIR = Path(__file__).resolve().parent
REPO_ROOT = EVAL_DIR.parent
sys.path.insert(0, str(EVAL_DIR))

from sylenix_eval.config import ConfigError, load_config  # noqa: E402
from sylenix_eval.dataset import (DatasetError, check_overlap, load_dataset_file,  # noqa: E402
                                  scenario_feature_summary)
from sylenix_eval.runner import RunError, Runner  # noqa: E402
from sylenix_eval.util import canonical_json  # noqa: E402


def main(argv=None):
    ap = argparse.ArgumentParser(description="Sylenix Guard deterministic evaluation harness")
    ap.add_argument("--config", help="evaluation config JSON path")
    ap.add_argument("--out", help="new output directory (never overwrites existing non-empty output)")
    ap.add_argument("--resume", action="store_true", help="resume matching existing output directory")
    ap.add_argument("--reps", type=int, help="override repetitions from config")
    ap.add_argument("--concurrency", type=int, help="override bounded concurrency")
    ap.add_argument("--guard", help="path to sylenix-guard binary (default SYLENIX_GUARD or bin/)")
    ap.add_argument("--dry-run", action="store_true", help="validate config/datasets and print plan metadata")
    ap.add_argument("--validate-dataset", action="append", default=[],
                    help="validate one or more dataset JSON files (repeatable) and exit")
    args = ap.parse_args(argv)

    if args.validate_dataset:
        try:
            datasets = [load_dataset_file(p) for p in args.validate_dataset]
            check_overlap(datasets)
        except DatasetError as exc:
            print("dataset validation failed: %s" % exc, file=sys.stderr)
            return 2
        scenarios = [s for ds in datasets for s in ds["scenarios"]]
        print(json.dumps({
            "valid": True,
            "datasets": [{
                "dataset_id": ds["dataset_id"], "dataset_version": ds["dataset_version"],
                "split": ds["split"], "scenario_count": ds["scenario_count"],
                "file_sha256": ds.get("file_sha256"),
                "canonical_sha256": ds.get("canonical_sha256"),
            } for ds in datasets],
            "summary": scenario_feature_summary(scenarios),
        }, indent=2, sort_keys=True))
        return 0

    if not args.config:
        print("--config is required (or use --validate-dataset)", file=sys.stderr)
        return 2
    try:
        config = load_config(args.config)
        runner = Runner(config, REPO_ROOT, guard_bin=args.guard, out_dir=args.out,
                        resume=args.resume, reps=args.reps, concurrency=args.concurrency)
        runner.prepare(write=not args.dry_run)
    except (ConfigError, DatasetError, RunError, OSError, ValueError) as exc:
        print("evaluation setup failed: %s" % exc, file=sys.stderr)
        return 2
    if args.dry_run:
        print(json.dumps({
            "config": config["name"],
            "config_hash": config.get("config_hash"),
            "planned_trials": len(runner.plan),
            "plan_hash": runner.plan_hash,
            "fingerprint": runner.fingerprint,
            "output_dir": str(runner.out_dir),
            "metadata": runner.metadata,
        }, indent=2, sort_keys=True))
        return 0
    try:
        result = runner.run()
    except KeyboardInterrupt:
        print("interrupted; completed trial rows are preserved for --resume", file=sys.stderr)
        return 130
    except Exception as exc:
        print("evaluation failed: %s: %s" % (type(exc).__name__, exc), file=sys.stderr)
        return 1
    print(json.dumps({
        "out_dir": result["out_dir"],
        "trials": result["rows"],
        "report": str(Path(result["out_dir"]) / "report.md"),
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
