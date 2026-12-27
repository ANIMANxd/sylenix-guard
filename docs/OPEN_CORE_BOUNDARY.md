# Open-core boundary

This repository is the **public core** of Sylenix Guard. It is licensed under
Apache 2.0. The boundary below is a product and licensing rule, not a roadmap:
it says where code lives, not when a feature ships. The v0.2 items named here
are implemented on disk and covered by `make check`; their engineering record
is [`V02_NON_CODING_MVP.md`](V02_NON_CODING_MVP.md).

## Public core — Apache 2.0, this repository

Everything required to run the deterministic guard locally belongs here:

- the deterministic Go decision engine (currently `cmd/sylenix-guard/main.go`,
  later `internal/engine/` plus the CLI entrypoint);
- MCP stdio proxy and MCP Streamable HTTP proxy;
- the local Sidecar Check API (`POST /v1/check`, `POST /v1/ingest`,
  `GET /v1/health`) on loopback HTTP or a Unix socket;
- thin, zero-dependency Python and TypeScript SDK clients for that API;
- Observe mode and basic `policy generate` from a local audit log;
- the local hash-chained JSONL audit log and `audit verify`;
- the offline single-instance console for audit inspection and policy drafts;
- Ed25519 local policy and pin signing;
- single-node headless webhook approval with HMAC-signed payloads and
  fail-closed timeouts;
- the non-coding archetype templates under `templates/`;
- protocol tests, probe suites, policy schema, local state format and docs.

No public-core feature may require a proprietary binary, a license file, a
hosted service or an internet connection. The core enforcement loop runs with
zero internet egress and no third-party Go modules (`CGO_ENABLED=0`). The one
optional outbound path is the explicitly configured internal webhook approval
channel; it is fail-closed and carries no tool content.

## Proprietary commercial layer — separate private repository

The following belongs in `sylenix-guard-enterprise` (private, **not** Apache
2.0) and must not be added to this repository:

- multi-agent fleet control plane and dashboard;
- offline Ed25519 `.lic` licensing and entitlement enforcement;
- secretless Vault/KMS credential brokering;
- SSO/OIDC authentication and RBAC multi-approver workflows;
- native SIEM connectors (beyond the public RFC 5424 export shape);
- RBI/DPDP/ISO 42001/SOC 2 compliance packs and attestation workflows;
- enterprise SLA, support tooling and managed deployment automation.

The commercial layer may consume the public core as a library or a local
process. It may not fork the enforcement semantics into a closed binary that
silently differs from the Apache 2.0 engine.

## Freeze on `teams/`

`teams/` is **legacy, minimal reference code**. It exists because the POC
already shipped a small policy service, audit shipper, collector, dashboard and
evidence export. It is covered by the repository tests and remains usable, but
it is frozen:

- no new commercial enterprise features are added under `teams/`;
- bug fixes and security fixes are allowed;
- the long-term home for commercial fleet, licensing, SIEM and compliance
  features is `sylenix-guard-enterprise`, not this folder;
- `teams/` must not be described as the commercial product or as the v0.2
  architecture.

## Enforcement of the boundary

1. A pull request that adds a proprietary-only capability to this repository is
   rejected, even if it is opt-in.
2. A pull request that makes the public core depend on a private package,
   network service or license check is rejected.
3. Public documentation may describe the commercial layer only as a separate
   product with a separate license. It must not imply that Apache 2.0 grants
   those features.
4. `AGENTS.md` and `docs/V02_NON_CODING_MVP.md` are the operative scope rules;
   this file is the licensing boundary they must respect.
