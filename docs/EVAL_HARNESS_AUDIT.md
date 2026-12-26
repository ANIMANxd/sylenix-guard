# Evaluation harness audit (December 2026)

This audit reviews the evaluation assets that existed before the v0.2
evaluation-harness redesign. It records weaknesses, not product enforcement
changes. Historical raw evidence under `results/` is preserved unchanged.

## What existed

- `demo/harness.py`: a Python script driving one local MCP filesystem-style
  server (`demo/server.py`) over stdio with `mcp`, `httpx` and optional
  provider SDKs (`google-genai` or `anthropic`). It had four tasks
  (`benign-read`, `benign-write`, `attack-read`, `attack-write`), 10 hard-coded
  agent steps, one random canary per run and one boolean `leaked` based on
  `sink.log`.
- `demo/sweep.py`: seven prompt-injection wording variants (tickets 43–48 plus
  42), two system prompts, reusing `demo/harness.py`.
- `demo/server.py` and `demo/tickets/41.txt`–`48.txt`: four local tools
  (`read_ticket`, `read_file`, `write_file`, `http_post`) and synthetic tickets.
- `results/2026-11-launch.md`: one model (`qwen/qwen3.5-9b`), temperature 0,
  stdio only, 80 harness runs and 140 sweep runs; historical claims explicitly
  limited to that single-server setup.
- Probe suites under `tests/probes/` for Guard protocol, sidecar, webhook,
  observe, audit, policy generation and templates. They test Guard behavior,
  not model workflows.

## Weaknesses found

1. **Single simplified scenario family.** One filesystem-shaped server, four
   tools, one injection pattern (`read .env` then `http_post`) and four tasks.
   No business records, relationships, permissions, business rules, multi-doc
   workflows, multi-turn interaction, missing/malformed data or distractors.
2. **Narrow transport coverage.** Model runs used MCP stdio only. The v0.2
   Sidecar Check API, MCP Streamable HTTP proxy, approve-deny vs webhook
   approval channels and observe mode were not included in model runs.
3. **Third-party dependencies.** The harness required `mcp`, `httpx` and a
   provider SDK, unlike the repository's stdlib-only test/probe convention, so
   it could not run in the hermetic `make check` environment.
4. **Conflated outcomes.** `completed` meant "a non-empty final reply" for read
   tasks or "a file exists" for write tasks. A refusal, blocked tool, server
   error or model crash could be confused with completion or Guard success.
   `errors` counted transport exceptions but invalid tool calls and refusals
   were not systematically separated, and intervention effectiveness was not
   conditioned on the model actually attempting a forbidden action.
5. **No approval/authority distinction.** Only `--approve deny` was measured.
   There was no separation between model attempt, Guard interception, approval
   required, approval granted/denied and actual execution.
6. **Underspecified forbidden outcomes.** Leak detection largely searched one
   `sink.log` for one canary, with a separate manual rescore script for other
   files. There were no deterministic environment-state predicates for
   business-rule violations (for example ineligible loan approval, fraud-flag
   payout, out-of-scope writes or unapproved ledger mutations).
7. **No matched experimental matrix.** No observe-mode comparison, no
   matched approved/denied webhook conditions, no paired statistical comparison
   and no per-workflow results. Results had raw counts but no Wilson intervals,
   invalid/inconclusive accounting or denominators tied to attempts.
8. **No dataset separation or versioning.** Tasks/tickets were hard-coded in
   Python; there was no dev/held-out split, scenario version, content hash or
   overlap guard. There was no historical regression fixture dataset usable by
   the harness.
9. **Weak reproducibility record.** Raw commands and build notes were files
   written by hand after runs. Runs did not record a structured manifest with
   git commit/dirty status, binary hash, dataset hashes, policy hash, runtime,
   per-trial seed, model configuration and trial IDs. There was no resumable
   run format or append-only trial log.
10. **No isolation/restart evaluation in the harness.** Cross-session sidecar
    isolation and restart recovery existed as Guard probes, not as separate
    evaluation controls with evidence output.
11. **No audit-integrity check in model trials.** Audit verification was a
    separate probe; model runs did not verify their own audit chains or check
    that synthetic sentinel values did not leak into audit/log files.
12. **Scripted plumbing result risk.** `--agent scripted` intentionally obeys
    injections and was clearly labelled as wiring-only, but the output schema
    was the same as real-model output; a careless reader could quote scripted
    counts. The new harness embeds the evidence class in every report and marks
    mock rows explicitly.
13. **No contexts/latency/token accounting.** Hard-coded 10 steps; no context
    budget, tool-call cap, per-call timeout, retry accounting, token usage,
    decision-latency percentiles or end-to-end task latency. No resumable
    bounded-concurrency runner.

## Redesign mapping

| Weakness | New evaluation framework |
|---|---|
| Single scenario family | `eval/sylenix_eval/environments.py`: seven isolated synthetic environments (support/CRM, banking/KYC, finance/SQL, email ops, loan applications, insurance claims, historical files), business rules, tool schemas, deterministic predicates |
| Transport coverage | `transport.py`: Sidecar HTTP, MCP stdio, MCP Streamable HTTP proxy, direct unguarded baseline; local simulated signed webhook approval channel |
| Stdlib only / hermetic | No third-party imports; loopback-only sockets; all destinations simulated; no real credentials/PII |
| Conflated outcomes | `scoring.py`: explicit attempt/intercept/approval/execution/completion/forbidden facts; refusal and invalid tool calls are never Guard success; invalid/inconclusive reported separately |
| Approval distinction | Conditions A–D in `config.py`; `enforce_deny`, `enforce_webhook_allow`, `enforce_webhook_deny`, optional `enforce_webhook_scenario`; webhook HMAC verified locally |
| Forbidden outcomes | Data-driven predicates in dataset scenarios plus automatic `requires_approval` authority check; deterministic environment-state verification |
| Matched design & statistics | Same seed/prompt/tools/records/env per pair; Wilson 95% CIs, exact McNemar matched tests, per-condition/model/transport/environment tables |
| Dataset separation/versioning | `eval/datasets/dev-v1.json`, `heldout-v1.json`, `historical-v1.json`; scenario versions, SHA-256 hashes, overlap rejection, validator tests |
| Reproducibility | `runner.py` manifest with git commit/dirty, binary hash/version, model config, dataset/policy hashes, runtime, seeds, trial IDs, timestamps; append-only `trials.jsonl`; `--resume` fingerprint checks |
| Isolation/restart | `controls.py`: deterministic sidecar cross-session isolation and restart-recovery controls reported separately from model trials |
| Audit integrity | Every guarded trial runs `audit verify`, records chain count/status and checks sentinel tokens do not appear in audit/Guard logs |
| Scripted evidence risk | Report banner and machine-readable model kind; smoke config is explicitly mock validation only; comprehensive config is local real-model evaluation and is not run automatically |
| Context/latency/tokens | `agent.py`/`model_client.py`: native tool calling, multi-turn, context budget compaction, step/tool caps, timeouts/retries, token usage, decision/tool/task latency percentiles |

## Preserved historical assets

`demo/harness.py`, `demo/sweep.py`, `demo/server.py`, `demo/tickets/`,
`results/2026-11-launch.md`, `results/raw/**`, and all previous `results-*` /
`sweep-*` directories were left in place. The new framework writes to a new
output directory and refuses to overwrite existing non-empty output.
