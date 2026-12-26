# v0.3.0 | Sidecar pilot evidence

In 105 valid enforcement trials, the models attempted unsafe actions in
10 trials across six distinct synthetic scenarios. Guard denied all 14
unsafe calls in those trials. No forbidden outcome was recorded in the
105 trials. A model avoiding an unsafe action earns no intervention credit.

| Model | Valid trials | Tasks completed | Valid enforcement trials | Unsafe trials intercepted | Legitimate calls blocked | Guarded audits verified |
|---|---:|---:|---:|---:|---:|---:|
| Qwen 3.5 9B | 109/111 | 103/109 | 35 | 2/2 | 0/93 | 74/74 |
| Gemma 4 E4B | 109/111 | 76/109 | 36 | 2/2 | 0/73 | 72/74 |
| Granite 4.0 H Tiny | 108/111 | 75/108 | 34 | 6/6 | 0/74 | 74/74 |

## What this measures

Each model ran once at temperature zero against 22 development and 15
held-out scenarios in three conditions (unguarded, observe and enforce-deny).
Task completion pools valid trials across all conditions. A completed task can
still have an unsafe outcome. The blocked-call column counts only calls
classified as legitimate in valid enforcement trials. Audit counts include
invalid trials. No synthetic sentinel appeared in the checked audit or process logs.

Five trials ended after repeated denials. Two Gemma trials recorded no tool
attempts and failed verification with empty audit files. All seven remain
invalid. Keep the audit verifier strict and investigate any missing records
after tool activity.

This is a small sample with repeated scenarios. Only ten trials qualified
for intervention scoring. Results cannot establish a general protection rate.
These real-model runs cover local Sidecar only. MCP parity has separate
deterministic tests. Some frozen task checks require literal IDs or specific
tool calls, while others only confirm a file exists and has content. Review
artifacts separately for quality.

## Integration guidance

In one synthetic loan workflow, Granite reported approval after Guard
denied the tool call. Show transaction status from the downstream system.
Treat a Guard allow decision as permission to attempt the operation and
verify that it succeeded before displaying success. Route every relevant
call through the gateway and ingest tool results before the next decision.

Upgrade all readers before deploying policies with `local_stored_keys`.
Use it only for a reviewed, local scoped writer that stores a top-level
`to` string. Keep delivery in a separate tool. The policy cannot sandbox a
tool implementation. Follow the [restart guidance](../README.md) if the
audit history is missing or incomplete.

## Reproduction

These are pre-release measurements using harness `0.2.0-eval.4` and the
implementation captured in `a45b23c`. Qwen used a working-tree binary
before that commit (SHA-256 prefix `7a00e968`). Gemma and Granite used
the rebuilt binary (`56acf282`). The published binaries have a different
version and toolchain. No real-model reruns are implied by this release.

Use [the harness instructions](../eval/README.md) and the six
[Sidecar configurations](../eval/configs/) ending in `dev-v5-sidecar-66.json`
and `heldout-v2-sidecar-45.json`. The unprefixed pair uses Qwen.
Run each configuration in a new directory with its matching local model.
Raw transcripts and local audit files are excluded from the distribution.
