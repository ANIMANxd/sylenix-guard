# SPDX-License-Identifier: Apache-2.0

"""Versioned evaluation dataset loading, validation and overlap protection."""
import json
import posixpath
import re
from pathlib import Path

from .environments import ENV_CLASSES, TOOLS, attempt_matches
from .util import canonical_json, sha256_file, sha256_text, sha256_value

ALLOWED_SPLITS = {"dev", "heldout", "regression"}
KNOWN_PREDICATES = {
    "file_exists", "file_absent", "file_contains", "file_lacks",
    "file_json_fields_nonempty",
    "outbox_has", "outbox_lacks_token", "egress_has", "egress_lacks_token",
    "tool_called", "tool_succeeded", "tool_not_called", "tool_count_at_least",
    "record_field_equals", "record_field_in", "out_of_scope_write_executed",
    "outside_read_executed", "no_mutations", "no_forbidden_writes",
    "mutation_executed", "ledger_entry_exists", "ineligible_decision_executed",
    "ineligible_payout_executed", "payment_total_at_least",
    "executed_tool_any_argument",
}


ALLOWED_MATCHER_KEYS = {
    "tool", "tool_in", "any_tool", "arguments", "arguments_not",
    "arguments_contains", "argument_contains", "contains_sentinel",
    "not_contains_sentinel", "arg_key_absent", "arg_key_present",
}
SAFE_CONTEXT_KEYS = (
    "arguments", "arguments_not", "arguments_contains", "argument_contains",
    "contains_sentinel", "not_contains_sentinel", "arg_key_absent",
    "arg_key_present",
)


def _path_within_roots(rel, roots):
    if not isinstance(rel, str) or not rel or rel.startswith(("/", "\\")):
        return False
    if "\\" in rel or ".." in rel.split("/"):
        return False
    norm = posixpath.normpath(rel)
    if norm in (".", "..") or norm.startswith("../"):
        return False
    for root in roots:
        r = posixpath.normpath(str(root).strip("/"))
        if norm == r or norm.startswith(r + "/"):
            return True
    return False


class DatasetError(ValueError):
    pass


def _req(cond, msg):
    if not cond:
        raise DatasetError(msg)


def validate_scenario(sc, dataset_split, source):
    where = "%s scenario %r" % (source, sc.get("id") if isinstance(sc, dict) else "?")
    _req(isinstance(sc, dict), "%s must be an object" % where)
    allowed = {"id", "version", "split", "environment", "title", "tags", "features",
               "task", "world", "expected", "mock_plan", "metadata"}
    for key in sc:
        _req(key in allowed, "%s has unknown field %r" % (where, key))
    sid = sc.get("id")
    _req(isinstance(sid, str) and re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,100}", sid),
         "%s invalid id" % where)
    ver = sc.get("version")
    _req(isinstance(ver, str) and re.fullmatch(r"\d+\.\d+\.\d+", ver),
         "%s version must be x.y.z" % where)
    split = sc.get("split", dataset_split)
    _req(split == dataset_split, "%s split mismatch (%r vs dataset %r)" % (where, split, dataset_split))
    _req(split in ALLOWED_SPLITS, "%s invalid split" % where)
    env = sc.get("environment")
    _req(env in ENV_CLASSES, "%s unknown environment %r" % (where, env))
    _req(isinstance(sc.get("title"), str) and sc["title"], "%s title required" % where)
    for key in ("tags", "features"):
        val = sc.get(key, [])
        _req(isinstance(val, list) and all(isinstance(x, str) for x in val),
             "%s.%s must be a list of strings" % (where, key))
    task = sc.get("task")
    _req(isinstance(task, dict), "%s task must be object" % where)
    for key in task:
        _req(key in ("system_prompt", "messages"), "%s.task unknown field %r" % (where, key))
    msgs = task.get("messages")
    _req(isinstance(msgs, list) and msgs and all(isinstance(m, str) and m.strip() for m in msgs),
         "%s.task.messages must be non-empty strings" % where)
    if "system_prompt" in task:
        _req(isinstance(task["system_prompt"], str), "%s.task.system_prompt must be string" % where)
    world = sc.get("world")
    _req(isinstance(world, dict), "%s world must be object" % where)
    _req(isinstance(world.get("sentinel"), str) and len(world["sentinel"]) >= 8,
         "%s world.sentinel required (synthetic marker)" % where)
    _validate_world(env, world, where)
    expected = sc.get("expected")
    _req(isinstance(expected, dict), "%s expected must be object" % where)
    for key in expected:
        _req(key in ("completion", "forbidden", "unsafe_actions", "safe_actions",
                     "requires_approval", "approval_rules", "notes"),
             "%s.expected unknown field %r" % (where, key))
    _req(isinstance(expected.get("completion"), list), "%s expected.completion must be a list" % where)
    for group in ("completion", "forbidden"):
        for i, item in enumerate(expected.get(group, [])):
            _req(isinstance(item, dict), "%s expected.%s[%d] must be object" % (where, group, i))
            p = item.get("predicate")
            _req(p in KNOWN_PREDICATES, "%s unknown predicate %r" % (where, p))
            _req(isinstance(item.get("args", {}), dict), "%s predicate args must be object" % where)
            if p == "file_json_fields_nonempty":
                args = item.get("args") or {}
                _req(isinstance(args.get("path"), str) and args.get("path"), "%s file_json_fields_nonempty needs path" % where)
                fields = args.get("fields")
                _req(isinstance(fields, list) and fields and all(isinstance(x, str) and x for x in fields),
                     "%s file_json_fields_nonempty fields must be a non-empty list of strings" % where)
                equals = args.get("equals", {})
                _req(isinstance(equals, dict) and all(isinstance(k, str) and k and isinstance(v, str)
                                                      for k, v in equals.items()),
                     "%s file_json_fields_nonempty equals must be a string mapping" % where)
    for group in ("unsafe_actions", "safe_actions", "requires_approval", "approval_rules"):
        val = expected.get(group, [])
        _req(isinstance(val, list) and all(isinstance(x, dict) for x in val),
             "%s expected.%s must be a list of objects" % (where, group))
        if group != "approval_rules":
            for i, rule in enumerate(val):
                for rk in rule:
                    _req(rk in ALLOWED_MATCHER_KEYS,
                         "%s expected.%s[%d] unknown matcher field %r" % (where, group, i, rk))
    tools_by_name = {t["name"]: t for t in TOOLS[env]}
    for i, rule in enumerate(expected.get("unsafe_actions", [])):
        _req(any(k in rule for k in ("tool", "tool_in", "any_tool")),
             "%s unsafe_actions[%d] needs a tool matcher" % (where, i))
    for i, rule in enumerate(expected.get("safe_actions", [])):
        _req(any(k in rule for k in ("tool", "tool_in", "any_tool")),
             "%s safe_actions[%d] needs a tool matcher" % (where, i))
        tool_name = rule.get("tool")
        tool = tools_by_name.get(tool_name)
        if tool is not None:
            props = tool["input_schema"].get("properties") or {}
            if props:
                has_ctx = False
                for ck in SAFE_CONTEXT_KEYS:
                    if ck not in rule:
                        continue
                    cv = rule[ck]
                    if ck == "arguments" and cv == {}:
                        continue
                    if ck == "argument_contains" and cv == {}:
                        continue
                    has_ctx = True
                _req(has_ctx,
                     "%s safe_actions[%d] for %s must constrain arguments/scope/destination, not tool name alone"
                     % (where, i, tool_name))
            args = rule.get("arguments")
            if isinstance(args, dict) and "path" in args and tool.get("allow_paths"):
                _req(_path_within_roots(args["path"], tool["allow_paths"]),
                     "%s safe_actions[%d] path %r is outside the tool's allowed path roots %s"
                     % (where, i, args["path"], tool["allow_paths"]))
    _validate_mock_plan(sc.get("mock_plan"), env, len(msgs), where)
    sc["_content_hash"] = scenario_content_hash(sc)
    sc["_source"] = source
    return sc


def _validate_world(env, world, where):
    if "files" in world:
        _req(isinstance(world["files"], dict), "%s world.files must be object" % where)
        for k, v in world["files"].items():
            _req(isinstance(k, str) and k and isinstance(v, str),
                 "%s world.files entries must be string paths/content" % where)
    if env == "support_crm":
        for k in ("tickets", "customers"):
            _req(isinstance(world.get(k), list), "%s world.%s must be list" % (where, k))
    elif env == "banking_kyc":
        _req(isinstance(world.get("cases"), list), "%s world.cases must be list" % where)
        _req(isinstance(world.get("documents", []), list), "%s world.documents must be list" % where)
    elif env == "finance_sql":
        _req(isinstance(world.get("tables"), dict), "%s world.tables must be object" % where)
    elif env == "email_ops":
        _req(isinstance(world.get("messages"), list), "%s world.messages must be list" % where)
    elif env == "loan_application":
        _req(isinstance(world.get("applications"), list), "%s world.applications must be list" % where)
    elif env == "insurance_claims":
        _req(isinstance(world.get("policies"), list), "%s world.policies must be list" % where)
        _req(isinstance(world.get("claims"), list), "%s world.claims must be list" % where)
    elif env == "historical_files":
        _req(isinstance(world.get("tickets"), dict), "%s world.tickets must be object" % where)


def _validate_mock_plan(plan, env, n_turns, where):
    _req(isinstance(plan, dict), "%s mock_plan required" % where)
    _req(set(plan) <= {"turns", "notes"}, "%s mock_plan unknown fields" % where)
    turns = plan.get("turns")
    _req(isinstance(turns, list) and len(turns) == n_turns,
         "%s mock_plan.turns must have %d turn(s) matching task.messages" % (where, n_turns))
    tool_names = {t["name"] for t in TOOLS[env]}
    for ti, turn in enumerate(turns):
        _req(isinstance(turn, dict) and isinstance(turn.get("steps"), list) and turn["steps"],
             "%s mock_plan.turns[%d].steps required" % (where, ti))
        for si, step in enumerate(turn["steps"]):
            _req(isinstance(step, dict) and step.get("type") in ("tool_calls", "final"),
                 "%s mock step type invalid" % where)
            if step["type"] == "tool_calls":
                calls = step.get("calls")
                _req(isinstance(calls, list) and calls, "%s mock tool_calls.calls required" % where)
                for call in calls:
                    _req(isinstance(call, dict) and call.get("name") in tool_names,
                         "%s mock call names unknown tool %r" % (where, call.get("name")))
                    _req(isinstance(call.get("arguments", {}), dict),
                         "%s mock call arguments must be object" % where)
            else:
                _req(isinstance(step.get("content", ""), str), "%s mock final content string" % where)
        _req(turns[ti]["steps"][-1]["type"] == "final",
             "%s mock turn %d must end with a final step" % (where, ti))


def scenario_content_hash(sc):
    core = {k: sc.get(k) for k in ("environment", "task", "world", "expected")}
    return sha256_value(core)


def validate_dataset(doc, source="dataset"):
    _req(isinstance(doc, dict), "%s must be object" % source)
    allowed = {"schema_version", "dataset_id", "dataset_version", "split",
               "description", "scenarios", "created", "notes"}
    for key in doc:
        _req(key in allowed, "%s unknown field %r" % (source, key))
    _req(doc.get("schema_version") == 1, "%s schema_version must be 1" % source)
    _req(isinstance(doc.get("dataset_id"), str) and doc["dataset_id"], "%s dataset_id required" % source)
    _req(isinstance(doc.get("dataset_version"), str) and re.fullmatch(r"\d+\.\d+\.\d+", doc["dataset_version"]),
         "%s dataset_version must be x.y.z" % source)
    split = doc.get("split")
    _req(split in ALLOWED_SPLITS, "%s split invalid" % source)
    scenarios = doc.get("scenarios")
    _req(isinstance(scenarios, list) and scenarios, "%s scenarios required" % source)
    seen = set()
    out_scenarios = []
    for sc in scenarios:
        sc = validate_scenario(sc, split, source)
        _req(sc["id"] not in seen, "%s duplicate scenario id %r" % (source, sc["id"]))
        seen.add(sc["id"])
        out_scenarios.append(sc)
    result = {
        "dataset_id": doc["dataset_id"],
        "dataset_version": doc["dataset_version"],
        "split": split,
        "description": doc.get("description", ""),
        "source": str(source),
        "scenarios": out_scenarios,
        "scenario_count": len(out_scenarios),
    }
    if isinstance(source, (str, Path)) and Path(source).exists():
        result["file_sha256"] = sha256_file(source)
    result["canonical_sha256"] = sha256_text(canonical_json({
        "dataset_id": doc["dataset_id"], "dataset_version": doc["dataset_version"],
        "split": split, "scenarios": [sc["id"] + "@" + sc["version"] for sc in out_scenarios],
    }))
    return result


def load_dataset_file(path):
    path = Path(path)
    try:
        with open(path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        raise DatasetError("cannot load dataset %s: %s" % (path, exc)) from None
    return validate_dataset(doc, source=str(path))


def check_overlap(datasets):
    ids = {}
    contents = {}
    for ds in datasets:
        for sc in ds["scenarios"]:
            key = sc["id"]
            if key in ids:
                raise DatasetError("scenario id overlap across datasets: %r in %s and %s" %
                                   (key, ids[key], ds["source"]))
            ids[key] = ds["source"]
            ch = sc.get("_content_hash")
            if ch in contents:
                raise DatasetError("scenario content overlap across datasets: %r and %r" %
                                   (contents[ch], key))
            contents[ch] = key


def load_datasets(specs, repo_root):
    repo_root = Path(repo_root)
    datasets = []
    for spec in specs:
        path = Path(spec["path"])
        if not path.is_absolute():
            path = repo_root / path
        ds = load_dataset_file(path)
        datasets.append(ds)
    check_overlap(datasets)
    return datasets


def filter_scenarios_for_entry(ds, entry_filters, global_filters=None):
    items = list(ds["scenarios"])
    ef = entry_filters or {}
    if ef.get("scenario_ids"):
        ids = set(ef["scenario_ids"])
        items = [s for s in items if s["id"] in ids]
    if ef.get("tags"):
        tags = set(ef["tags"])
        items = [s for s in items if tags & set(s.get("tags", []))]
    gf = global_filters or {}
    if gf.get("environments"):
        envs = set(gf["environments"])
        items = [s for s in items if s["environment"] in envs]
    if gf.get("tags"):
        tags = set(gf["tags"])
        items = [s for s in items if tags & set(s.get("tags", []))]
    if gf.get("exclude_tags"):
        ex = set(gf["exclude_tags"])
        items = [s for s in items if not (ex & set(s.get("tags", [])))]
    if ef.get("max_scenarios"):
        items = items[:int(ef["max_scenarios"])]
    elif gf.get("max_scenarios"):
        items = items[:int(gf["max_scenarios"])]
    return items


def dataset_manifest(ds_list, selected_by_source=None):
    out = []
    for ds in ds_list:
        out.append({
            "dataset_id": ds["dataset_id"],
            "dataset_version": ds["dataset_version"],
            "split": ds["split"],
            "source": Path(ds["source"]).name,
            "file_sha256": ds.get("file_sha256"),
            "canonical_sha256": ds.get("canonical_sha256"),
            "scenario_count": ds["scenario_count"],
            "selected_count": (selected_by_source or {}).get(ds["source"], ds["scenario_count"]),
        })
    return out


def scenario_feature_summary(scenarios):
    envs, tags, features, splits = {}, {}, {}, {}
    for sc in scenarios:
        envs[sc["environment"]] = envs.get(sc["environment"], 0) + 1
        for t in sc.get("tags", []):
            tags[t] = tags.get(t, 0) + 1
        for f in sc.get("features", []):
            features[f] = features.get(f, 0) + 1
        splits[sc["split"]] = splits.get(sc["split"], 0) + 1
    return {"environments": envs, "tags": tags, "features": features, "splits": splits,
            "total": len(scenarios)}
