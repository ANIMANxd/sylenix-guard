# AGENTS.md — Sylenix Guard (v0.2)

Sylenix Guard is a gateway between an AI agent and the tools it calls. It runs
as an MCP stdio proxy, an MCP Streamable HTTP proxy, and a local Sidecar Check
API for non-MCP agents. The product target is headless, server-side autonomous
business agents with a 100% local, zero-internet-egress deployment.

The v0.2 implementation is in this tree. The historical 72-hour POC record is
[`docs/archive/POC_SPIKE.md`](docs/archive/POC_SPIKE.md); it is not the active
scope and must not be used to justify new work.

## Active scope

- [`docs/V02_NON_CODING_MVP.md`](docs/V02_NON_CODING_MVP.md) is the v0.2
  engineering spec and review record. Implement changes against it.
- [`docs/OPEN_CORE_BOUNDARY.md`](docs/OPEN_CORE_BOUNDARY.md) is the licensing
  and repository boundary. The public core is Apache 2.0; commercial fleet,
  licensing, Vault/KMS, SSO/RBAC, SIEM connectors and compliance packs belong
  in the separate private `sylenix-guard-enterprise` repository.
- [`docs/SPEC_FULL.md`](docs/SPEC_FULL.md) is long-term product intent. Read
  its section 2 (axioms) and section 3 (threat model), but do not implement
  beyond the active spec.
- `teams/` is frozen legacy/minimal reference code. Bug and security fixes are
  allowed; no new commercial features under Apache 2.0.

## Where things are

- `cmd/sylenix-guard/main.go`: CLI, flags, transport and process wiring.
- `cmd/sylenix-guard/phase2.go`: `serve`, `audit`, `policy generate`, observe
  hook and webhook approval wiring.
- `internal/engine/`: pure decision core (`Check`, `Ingest`, taint and
  confidentiality latches, path/egress classification, isolated sessions).
- `internal/policy/`: strict v0.2 YAML/JSON parser, capability classes and
  Ed25519 signing.
- `internal/audit/`: hash-chained JSONL writer/verifier with restart
  continuation.
- `internal/observe/`: privacy-preserving shadow record writer.
- `internal/generate/`: deterministic draft policy generator.
- `internal/approval/`: deny/dialog/webhook channels with HMAC request and
  response signing.
- `internal/sidecar/`: `/v1/check`, `/v1/ingest`, `/v1/health`.
- `sdk/python/`, `sdk/ts/`: zero-dependency clients and tests.
- `templates/`: support/CRM, KYC/document, finance/SQL and email operations.
- `tests/probes/`: the Python regression suites that `make check` runs.
- `teams/`: frozen legacy in-repo policy service, audit shipper, collector,
  dashboard and evidence exports. No third-party modules.

## Commands

```bash
make check             # gofmt, SPDX, vet, Go tests, SDKs, protocol/proxy/team probes
make build             # builds bin/sylenix-guard and bin/sylenix-teams
make gif               # regenerates demo/quickstart.gif with vhs
make harness-scripted  # wiring check only; never quote its numbers
```

## Non-negotiable rules

1. **Stdlib only.** No third-party Go modules. `CGO_ENABLED=0`. The core
   enforcement loop and its tests make no external network calls.
2. **Never weaken a security check or delete a test to make something pass.**
   Fix the cause. If behavior intentionally changes, update its probe in the
   same commit and document the change; never loosen a block silently.
3. **Unknown means most restrictive.** Unmapped tools, unparseable frames,
   ambiguous paths/destinations and anything the guard cannot classify are
   treated as sinks, never as read-only.
4. **Never log argument values, secrets, PII, query strings or tool output.**
   Audit records contain event names, tool names, argument key names, decisions,
   categories and rule names only. The harness may record test data in per-run
   transcripts.
5. **No external network in the core loop.** The sidecar binds loopback or a
   Unix socket. The only optional outbound path is the explicitly configured
   internal webhook approval channel; it is fail-closed, follows no redirects,
   verifies its response HMAC and never carries tool content, SQL, bodies or
   query strings.
6. **Detection only tightens.** Observe mode may suppress a live block, but the
   recorded `would_block` decision must be the exact enforcing decision.
7. **Respect the open-core boundary.** No proprietary-only feature, license
   check or private dependency may enter this repository. Do not reference
   other Sylenix Labs products.
8. **Do not claim behavior the code does not have.** If a feature is not in
   this tree, say so. Update the limitations and docs when behavior changes.
9. **Keep `make check` green.** Add a regression test for every security fix.
   Prefer a probe that drives the real binary, plus a Go unit test where the
   helper is pure.
10. **Keep `teams/` frozen.** No new commercial enterprise features under
    Apache 2.0, and no `internal/` package may import `teams/`.

## When in doubt

State the ambiguity and ask. Do not invent a feature, relax a rule, or widen
the public core to make a demo simpler.
