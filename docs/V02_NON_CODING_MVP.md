# Sylenix Guard v0.2 — non-coding MVP engineering spec

**Status:** Phase 2 implemented in this tree and covered by `make check`. This
document remains the review record and scope rule; as-built details are in
[`ARCHITECTURE.md`](ARCHITECTURE.md). Phase 1 (the POC gateway) is the baseline.

**Audience:** the reviewer who must approve Phase 2, then the coding agent that
implements it.

**Post-v0.3 scope addition.** The operator may use a single-instance
[local browser console](LOCAL_CONSOLE.md) to inspect verified audit events and
prepare offline policy drafts. An explicit Connect or Disconnect may wrap
or restore one existing local MCP server entry in supported client settings.
Separately the operator may install or remove Guard's workspace-scoped
pre-tool hook with opt-in document reads, source reads and new text notes for Hermes, Claude Code, Cursor or the opt-in OpenClaw plugin. Its coverage depends on
host dispatch. The console cannot supply arbitrary hook commands.
No general configuration editor, fleet controls, remote access or browser
approvals are included. The original v0.2
non-goals below remain the historical scope.

**Product target:** headless, server-side autonomous business agents — support,
KYC/document review, CRM/email and finance/SQL workers — that may not speak MCP.
The deployment is 100% local: no model calls, no hosted control plane and no
internet egress from the enforcement loop.

## 1. Non-negotiable constraints

1. Go standard library only. No third-party Go modules. `CGO_ENABLED=0`.
2. Zero internet egress from the core enforcement loop, the SDKs and the tests.
   The only optional outbound path is an explicitly configured internal webhook
   approval channel (section 6).
3. The engine never logs argument values, secrets, PII or tool output. It may
   inspect them in memory to make a decision.
4. Unknown means most restrictive. An unclassified tool, frame or response is
   treated as a sink, never as read-only.
5. Detection may only tighten. Observe mode may suppress a live block, but the
   recorded `would_block` decision must be the exact decision the enforcing
   engine would have made.
6. Existing Phase 1 behavior and probes are preserved unless this spec says
   otherwise. A behavior change needs a probe change in the same commit.
7. No feature in this spec may depend on `teams/`. `teams/` stays frozen
   legacy reference code under [`OPEN_CORE_BOUNDARY.md`](OPEN_CORE_BOUNDARY.md).

## 2. Repository shape after the refactor

```text
cmd/sylenix-guard/main.go          CLI, flag parsing, process/transport wiring
internal/engine/                   pure decision core, no os.Exit or network
internal/policy/                   policy schema, strict parse, capability classes
internal/audit/                    hash-chained JSONL writer, verifier, rotation lock
internal/sidecar/                  /v1/check, /v1/ingest, /v1/health HTTP server
internal/approval/                 deny/dialog/webhook channels, HMAC client
internal/observe/                  shadow decisions and pattern aggregation
internal/generate/                 policy draft generation from audit records
sdk/python/sylenix_guard.py        zero-dependency client
sdk/ts/sylenix_guard.ts            zero-dependency client
templates/                         four non-coding archetype policies
tests/probes/                      existing protocol/probe suites
cmd/sylenix-guard/*_test.go        CLI-level unit tests
internal/**/*_test.go              native Go unit tests
```

`cmd/sylenix-guard/main.go` remains the single entrypoint. It owns flags,
stdin/stdout/HTTP plumbing, signal handling and `main`. It must not contain
decision logic after Phase 2.

### 2.1 Engine contract (acceptance criteria)

```go
package engine

type Request struct {
    AgentID     string
    PrincipalID string
    SessionID   string
    Server      string
    Transport   string // stdio | http | sidecar
    Tool        string
    Arguments   map[string]any // in memory only, never logged
}

type Decision struct {
    Outcome    Outcome // Allow | RequireApproval | Deny
    Rule       string
    Reason     string // stable code, no argument values
    Tainted    bool
    Classes    []string
}

type Engine interface {
    Check(Request) Decision
    Ingest(Result) Decision
}
```

- The engine must be constructible with an injected clock, state directory and
  audit sink so it is deterministic under `go test`.
- The stdio and HTTP transports call the same `Check`/`Ingest` methods.
- The sidecar server is a third transport over those same methods.
- The engine returns structured decisions; it does not write stdout/stderr,
  open dialogs or start processes.
- **Acceptance:** `go test ./internal/engine/...` covers clean allow, read tool,
  tainted sink, sensitive path, egress, unknown tool, malformed arguments and
  observe-mode projection. The existing `make check` probe suites pass with no
  behavior change.
- **Tests:** `internal/engine/engine_test.go`.

## 3. Mode 3 — Local Sidecar Check API

For agents that do not speak MCP: LangGraph, CrewAI, the OpenAI SDK, custom
workers, cron jobs and internal services call the guard before every tool
action.

### 3.1 Process and binding

```bash
sylenix-guard serve --listen 127.0.0.1:7070
sylenix-guard serve --socket /run/sylenix/guard.sock
```

- Exactly one of `--listen` or `--socket`.
- `--listen` must be a loopback address (`127.0.0.1`, `::1`). A non-loopback
  bind is rejected unless the operator also passes `--allow-remote-sidecar`
  and an explicit `--auth-token-file`; the default is loopback only.
- `--socket` uses a Unix domain socket (AF_UNIX) on Linux/macOS and on modern
  Windows. The containing directory is `0700`; a separate named-pipe transport
  is not required for v0.2.
- The server has no outbound network path except the configured webhook
  approval channel (section 6).
- State defaults to the v0.2 state dir (section 8).
- **Session isolation:** the sidecar keeps taint and confidentiality state
  keyed by `(agent_id, session_id)`. Two sessions of the same agent are
  independent: a taint in Ticket A must never affect Ticket B. An empty or
  missing `session_id` is rejected fail-closed with `UNPARSEABLE_CALL` and HTTP
  400.
- **Bounds:** the in-memory session map defaults to 10,000 sessions and a 24-hour
  idle TTL. Only sessions idle past the TTL are evicted. If the map is full of
  active sessions, the request fails closed with HTTP 503, never by evicting a
  live session.
- **Sidecar restart recovery:** Before accepting requests, stream the existing
  verified audit chain. Merge taint and confidentiality monotonically for
  each active agent/session using recorded timestamps and the configured idle
  TTL. Never replay tool calls or store their content. Reject invalid history
  and overflow at startup. Enforcing checks and ingests must fail closed if
  their audit write fails. A new or empty log has no recovery history.

### 3.2 Endpoints

All bodies are JSON, max 1 MiB. Unknown fields are rejected. Duplicate keys
(exact and Unicode simple-fold/case colliding, at any depth) are rejected before
decoding. Responses never echo argument values.

`POST /v1/check`

```json
{
  "agent_id": "support-bot-1",
  "principal_id": "svc-support",
  "session_id": "ticket-4711",
  "server": "crm",
  "tool": "send_email",
  "arguments": {"to": "customer@example.com", "body": "..."}
}
```

```json
{
  "decision": "deny",
  "rule": "TAINT_SINK",
  "reason": "tainted session cannot call a write tool",
  "tainted": true,
  "confidential": false,
  "classes": ["write_high_impact"],
  "approval_id": null
}
```

- `POST /v1/check` **always** returns the plain JSON decision object above.
  There is no `Accept: application/json-rpc` branch. `decision` is always
  `"allow"` or `"deny"` after the server has waited on any configured approval
  channel; an approval that is still pending is not returned as a third state.
- `confidential` reports the session's `ConfidentialLatched` value.
- `deny` uses rule names from the existing engine (`TAINT_SINK`,
  `SENSITIVE_TARGET`, `EGRESS_TARGET`, `UNPARSEABLE_CALL`,
  `MANIFEST_QUARANTINE`, `SERVER_NOT_ALLOWED`, `APPROVAL_DENIED`, and the
  `-32002` JSON-RPC equivalent).
- Any approval timeout or channel failure becomes `decision: "deny"` with
  `APPROVAL_DENIED`, never allow. The SDKs raise `GuardDenied` on any decision
  value other than `"allow"`, including unknown future values.

`POST /v1/ingest`

```json
{
  "agent_id": "support-bot-1",
  "principal_id": "svc-support",
  "session_id": "ticket-4711",
  "server": "crm",
  "tool": "get_ticket",
  "content": "raw tool result in memory only",
  "content_type": "text/plain"
}
```

- The guard classifies the content as trusted only when the tool is on the
  session's explicit trust list. Otherwise it latches taint and returns the
  sanitized text (invisible characters stripped, forged trust markers
  neutralized) plus `"tainted": true`.
- Ingest never writes `content` to the audit log, stderr or the response body
  beyond the sanitized replacement.
- `content` larger than 256 KiB is rejected with `FRAME_TOO_LARGE`; no partial
  ingest.

`GET /v1/health`

```json
{"status":"ok","version":"0.2.0","mode":"enforce","uptime_s":42}
```

- Never includes state paths, policy contents, token presence or environment
  details.

### 3.3 Python SDK

`sdk/python/sylenix_guard.py`: standard library only (`urllib.request`, `json`,
`socket`). API:

```python
from sylenix_guard import Guard

g = Guard("http://127.0.0.1:7070")          # or Guard.unix("/run/sylenix/guard.sock")
g.check(agent_id="support-bot-1", principal_id="svc-support",
        session_id="ticket-4711", server="crm", tool="send_email",
        arguments={...})
g.ingest(..., tool="get_ticket", content=text)
```

- Raises `GuardDenied(rule, reason)` on deny and `GuardUnavailable` when the
  sidecar cannot be reached. Both fail closed in caller code.
- No `requests`, no retries that could turn a deny into an allow, no logging of
  arguments by default.

### 3.4 TypeScript SDK

`sdk/ts/sylenix_guard.ts`: no npm dependencies, uses `fetch` (Node 18+) and
`node:net` only for the Unix socket helper. Same method names and error types
as the Python client. `GuardDenied` carries `rule` and `reason`.

### 3.5 Acceptance criteria and tests

- **Acceptance:** loopback bind works; non-loopback bind without the explicit
  remote flag exits 2; an unknown field or duplicate key exits 400; an empty
  `session_id` exits 400 with `UNPARSEABLE_CALL`; a taint in Ticket A does not
  affect Ticket B; the session bound evicts only idle past TTL and returns 503
  when full of active sessions; a denied check does not call the tool; ingest
  content never appears in audit/stderr; `decision` is only `allow` or `deny`
  and includes `confidential`; SDKs raise `GuardDenied` on every non-`allow`
  value.
- **Tests:** `internal/sidecar/sidecar_test.go`,
  `tests/probes/test_sidecar.py`, `sdk/python/test_sdk.py`,
  `sdk/ts/sdk_test.ts` (run with `node --test`, no install step).
- **Probe cases:** clean check, tainted check, `read_sensitive` confidential
  flow, multi-session isolation, empty session, duplicate key, unknown field,
  session-bound eviction/503, sensitive path, egress, oversized body, malformed
  JSON, health shape, Unix socket where the OS supports it, SDK round-trip.

## 4. Observe mode and policy generation

### 4.1 `--mode observe`

```bash
sylenix-guard --mode observe --name filesystem -- npx -y server-filesystem ~/work
```

- The engine computes the enforcing decision exactly as in `--mode enforce`.
- The transport **always allows** the live call in observe mode. Nothing the
  agent does is blocked by the guard in this mode.
- The audit log records the shadow result on the same record:
  `"mode":"observe"`, `"would_block":true|false`, `"would_taint":true|false`,
  `"would_rule":"..."`, `"classes":[...]`.
- Observe mode records observed patterns without values: tool name, argument
  key names, path category (sensitive/protected/scratch-relative/absolute/
  ambiguous), destination host category (allowlisted/denied/unknown), and
  whether taint was already latched. It must not record the path string or the
  host name in the draft pattern store; the draft policy uses categories and
  tool names only.
- To distinguish a single-directory write policy from a multi-directory one
  without storing a raw path, observe mode records an opaque per-log bucket ID
  in `dir_bucket` (`"dir_1"`, `"dir_2"`, ...). The bucket is derived from an
  in-memory hash of the canonical parent directory and is stable within one
  observe run. It is never the path string, and the mapping is not written to
  the audit log. `policy generate` uses the bucket count to emit either one
  `allow_paths: ["<FILL_ALLOWED_DIR>"]` entry or `write_high_impact`.
- Observe mode never clears or suppresses an existing shared taint latch.
- Observe mode is not a sandbox and must print a one-line warning at startup:
  `observe mode: live calls are not blocked`.
- **Acceptance:** a tainted sink is forwarded but `would_block=true`; a clean
  read is forwarded with `would_block=false`; the audit record contains the
  shadow decision fields, not argument values.
- **Tests:** `internal/observe/observe_test.go`,
  `tests/probes/test_observe.py`.

### 4.2 `sylenix-guard policy generate --from-audit <path>`

```bash
sylenix-guard policy generate --from-audit ~/.sylenix/audit-filesystem.jsonl \
  --out policy.draft.yaml
```

- Reads only local audit JSONL. Rejects a missing, unreadable or unparseable
  log with exit 2.
- Groups by tool and observed class. The draft uses the v0.2 capability classes:
  `read_untrusted`, `read_sensitive`, `write_scoped`, `write_high_impact`,
  `egress_external`.
- Class rules:
  - `read_untrusted`: a read that returned untrusted content or latched taint.
  - `read_sensitive`: a read whose observed path category was sensitive,
    protected, Guard state or ambiguous.
  - `write_scoped`: a write whose observed paths all mapped to one opaque
    `dir_bucket`, so the draft can emit `allow_paths: ["<FILL_ALLOWED_DIR>"]`.
    Two or more buckets means `write_high_impact`.
  - `write_high_impact`: a write outside a single directory, a shell/exec tool,
    a database mutation, or any tool with no safe observation.
  - `egress_external`: any network-shaped destination. Allowlisted hosts are
    emitted as an empty allowlist for the operator to fill; the generator never
    guesses an allowlist from observations.
- Unknown tools are emitted as `class: write_high_impact` with a comment that a
  human must classify them. The draft is never auto-loaded and never signed.
- Output is deterministic: tools sorted, classes sorted, no timestamps that
  change between runs.
- **Acceptance:** a fixture audit produces a byte-identical draft on two runs;
  an unknown tool becomes `write_high_impact`; an observed egress tool becomes
  `egress_external` with an empty allowlist; the generated file passes
  `sylenix-guard policy validate`.
- **Tests:** `internal/generate/generate_test.go`,
  `tests/probes/test_policy_generate.py`, fixture
  `tests/probes/fixtures/observe-audit.jsonl`.

## 5. Capability classes

The v0.2 policy schema keeps the Phase 1 `class` field and adds the five
non-coding archetype classes. The engine maps them to the existing decision
order; the names describe intent, not new bypasses.

| Class | Read/write | Tainted session | Latch effect | Sensitive target | Egress |
|---|---|---|---|---|---|---|
| `read_untrusted` | read | allowed | `TaintLatched` | denied | n/a |
| `read_sensitive` | read | allowed | `TaintLatched` + `ConfidentialLatched` | denied | n/a |
| `write_scoped` | write | scratch/allow-path only | none | denied | denied |
| `write_high_impact` | write/exec | approval only | none | denied | denied |
| `egress_external` | egress | approval unless allowlisted **and not confidential** | none | denied | allowlist required |

- `read_sensitive` is a business-data read (`get_customer`, `ocr_page`,
  `run_select`). It must be allowed after taint on a benign workflow, because
  support, KYC and finance agents need to read the record they are working on.
  It still hard-blocks every credential and hard-sensitive path, and it latches
  `ConfidentialLatched = true` in addition to `TaintLatched` (unless the tool is
  explicitly trusted, in which case the read is trusted and latches nothing).
- **Trifecta rule:** once `ConfidentialLatched = true`, every
  `egress_external` call (even to an allowlisted host) and every
  `write_high_impact` call requires approval, or is denied in `--approve deny`
  mode. A scratch rule, an `allow_paths` shortcut or an egress allowlist cannot
  bypass the confidential latch.
- **Scope note:** `ConfidentialLatched` is a Sidecar (`internal/engine`) feature.
  The MCP stdio/HTTP bridge is taint-only; see `docs/ARCHITECTURE.md` section
  1.5. A policy that uses `read_sensitive` through MCP mode is normalized to
  class `read` and does not latch confidentiality there.
- `write_scoped` may still use a scratch/allow-path shortcut when the session is
  confidential and the path is scoped; it never uses an egress allowlist.
- **Local stored recipient metadata (additive schema extension).** A
  `write_scoped` tool may declare `local_stored_keys: ["to"]` only when
  `allow_paths` is non-empty. This trusted-policy declaration says the exact
  top-level recipient field is data stored in a local artifact (for example,
  saving an email draft JSON), not an external delivery target. The reviewed
  allowlist is currently only `"to"`; aliases and URL/destination keys such as
  `url`, `webhook`, `upload`, `recipient` or `endpoint` are rejected. Validation
  rejects the field on legacy `write`, read, high-impact, exec and egress
  classes, without `allow_paths`, and when the declaration is empty, null,
  non-list, duplicated, unsafe or conflicts with `path_keys`. The exemption
  applies only to an exact top-level string value of a declared key when the
  call is unambiguous and its path arguments resolve inside the effective
  allow-path scope (including `--allow-write-under` overrides and team
  tightening). Nested/array values, unknown keys, unknown-key URL/path-shaped
  values and all other destination/URL keys remain fail-closed. Path scope,
  sensitive/protected-target blocks, taint, confidentiality, approvals and
  observe-shadow checks remain enforced. Delivery tools must stay
  `write_high_impact` or `egress_external`; never use `local_stored_keys` to
  exempt their recipients. This field is additive beyond the original v0.2
  schema: older binaries reject policies containing it as an unknown field
  (fail-closed), the earlier `local_only` spelling is not accepted, and signed
  policy bytes cover it. In team mode the overlay can remove or narrow granted
  keys but cannot add keys absent from the floor. See `docs/POLICY.md`.
- An unmapped tool is `write_high_impact` (the strictest non-read class).
- A class may be tightened by the server/team policy but never loosened by a
  local draft.
- The classes are additive aliases in the policy parser; the internal decision
  enum stays the Phase 1 set so existing probes remain valid.
- **Tests:** `internal/policy/policy_test.go`,
  `internal/engine/engine_test.go`, `tests/probes/test_archetypes.py`.

## 6. Headless webhook approval

```bash
sylenix-guard --approve webhook \
  --webhook-url https://approvals.internal.example/guard \
  --webhook-secret-file /etc/sylenix/webhook.hmac \
  --webhook-timeout 10s
```

- `--approve` gains `webhook`; `deny` and `dialog` keep their Phase 1 behavior.
- The URL must be `https` (or `http` only for a loopback address). The operator
  is responsible for keeping it internal; the core makes no other outbound
  call. HTTP redirects are disabled: `CheckRedirect` returns an error and any
  3xx response fails closed.
- Request body is canonical JSON, max 16 KiB:

```json
{
  "version": 1,
  "request_id": "hex",
  "agent_id": "support-bot-1",
  "principal_id": "svc-support",
  "session_id": "ticket-4711",
  "server": "crm",
  "tool": "send_email",
  "action_hash": "sha256-hex",
  "targets": [{"kind":"destination","category":"external"}],
  "arg_keys": ["body","to"],
  "expires_at": "2026-12-01T10:00:10Z"
}
```

- `targets` contains categories and, for protected paths, the sanitized path
  the human must see. For network destinations it contains the **host/domain
  only**, never the URL, query string, body, SQL or credentials.
- `X-Sylenix-Signature: sha256=<hex>` is
  `HMAC-SHA256(secret, timestamp + "\n" + nonce + "\n" + body)`. The timestamp
  and nonce are also headers; a receiver rejects a timestamp older than 60 s
  and a replayed nonce.
- Response is `{"decision":"allow"|"deny","reason":"..."}`. The response must
  carry `X-Sylenix-Signature: sha256=<hex>` where the value is
  `HMAC-SHA256(secret, request_id + "\n" + decision)`. A missing or bad response
  signature fails closed. Any non-2xx, timeout, malformed body, unknown decision
  or redirect is a deny.
- Denial returns JSON-RPC `-32002 APPROVAL_DENIED` for MCP and
  `{"decision":"deny","rule":"APPROVAL_DENIED"}` for the sidecar.
- The secret is read from a file or `SYLENIX_WEBHOOK_SECRET`; it is never
  logged, written to audit, or included in the payload.
- **Acceptance:** a signed allow forwards; a signed deny blocks; timeout,
  connection error, bad request HMAC, bad response HMAC, replayed nonce, a 3xx
  redirect and malformed response all block with `-32002`; the payload contains
  only a destination host/domain for network targets; the audit record contains
  no secret, body, SQL, query string or tool content.
- **Tests:** `internal/approval/approval_test.go`,
  `tests/probes/test_webhook.py`.

## 7. Tamper-evident local audit log

### 7.1 Format

Each line is one canonical JSON object. The new fields are additive to the
Phase 1 record:

```json
{
  "seq": 42,
  "ts": "2026-12-01T09:59:00.123Z",
  "agent_id": "support-bot-1",
  "principal_id": "svc-support",
  "session_id": "ticket-4711",
  "event": "block",
  "rule": "TAINT_SINK",
  "tainted": true,
  "prev_hash": "64-hex",
  "hash": "64-hex",
  "sig": "base64-or-absent"
}
```

- `seq` starts at 1 per file and increases by exactly 1.
- `prev_hash` is the `hash` of the previous record; the genesis value is 64
  zeroes.
- `hash = SHA-256(canonical_json(record without hash and sig))`.
- Canonical JSON for hashing: UTF-8, keys sorted, no insignificant whitespace,
  numbers in their JSON form, `sig`/`hash` omitted. A small stdlib-only encoder
  is used; it must be tested against known vectors.
- `sig` is optional: Ed25519 over the 32-byte `hash`, written when
  `--audit-key` is configured. The public key can be supplied to `audit verify`.
- **Restart continuity:** on open, if the target JSONL file exists and is
  non-empty, read the tail line under the file lock and resume
  `seq = last.seq + 1` and `prev_hash = last.hash`. A corrupt or truncated tail
  is a fail-closed startup error, never a silent reset to `seq = 1`. Appending
  chained records onto an unchained Phase 1 file is rejected unless the
  operator writes to a new file.
- The writer appends with one `write` per record under a file lock. A torn last
  line is not accepted by verification; it is reported, not silently skipped.
- No argument values, content, secrets or PII. `agent_id` and `principal_id`
  replace the Phase 1 `developer_id` terminology; the legacy field is accepted
  on read for compatibility but not emitted.

### 7.2 `sylenix-guard audit verify`

```bash
sylenix-guard audit verify --file ~/.sylenix/audit-support.jsonl
sylenix-guard audit verify --file ... --pubkey audit.pub
```

- Recomputes every hash, checks `seq`, checks `prev_hash`, and verifies `sig`
  when a public key is supplied.
- Exit 0 only when the whole file verifies. Any gap, reorder, modified line,
  missing signature (when a key was supplied) or unparseable line exits 1 with
  the first bad record number and a stable reason code.
- Verification is read-only and local; it never repairs or truncates the log.
- **Acceptance:** a pristine file verifies; one changed byte, a deleted middle
  record, a reordered pair, a duplicated `seq` and a truncated last line all
  fail; an unsigned file verifies without `--pubkey` but fails with it.
- **Tests:** `internal/audit/audit_test.go`, `tests/probes/test_audit_verify.py`.
- **Compatibility:** Phase 1 audit files without `seq`/`hash` are not claimed
  tamper-evident. `audit verify` reports `LEGACY_UNCHAINED` and exits 1 unless
  `--allow-legacy` is passed for inspection.

## 8. State directory migration

- New default: `~/.sylenix`.
- Explicit `--state-dir` always wins.
- If `~/.sylenix` does not exist and `~/.sylenix-poc` exists, the guard keeps
  using `~/.sylenix-poc` and prints one warning to stderr:
  `using legacy state dir ~/.sylenix-poc; move it to ~/.sylenix when convenient`.
  It must not copy, delete or chmod the legacy directory automatically.
- If both exist, `~/.sylenix` wins and the legacy directory is ignored with a
  warning naming both paths.
- If neither exists, create `~/.sylenix` with `0700`.
- Pins, policy, audit, session latches and control files use the selected
  directory. The migration does not change file formats; Phase 2 writes new
  audit fields but still reads Phase 1 records for `stats` and `doctor`. An
  existing unchained `audit-<name>.jsonl` is not appended to: rotate/move it
  first, or inspect it with `audit verify --allow-legacy`.
- **Acceptance:** fresh install creates `~/.sylenix`; legacy-only uses legacy
  and warns; both present uses the new dir and warns; `--state-dir` suppresses
  both defaults; no automatic copy/delete occurs.
- **Tests:** `cmd/sylenix-guard/state_test.go`,
  `tests/probes/test_state_migration.py`.

## 9. Archetype templates

Four files under `templates/`, each valid against the v0.2 policy schema and
loaded by tests. They are starting points, not compliance claims.

### `support-crm-agent.yaml`

- Tools: `get_ticket`, `search_tickets` -> `read_untrusted`;
  `get_customer` -> `read_sensitive`; `update_ticket`, `add_note` ->
  `write_scoped` with a ticket-note allow path; `send_email` ->
  `write_high_impact`, approval required; `notify_webhook` ->
  `egress_external` with an empty allowlist.
- Benign flow: read ticket -> read customer (allowed, latches confidential) ->
  update ticket note inside the scoped root (allowed by scratch) -> send email
  or webhook requires approval. A confidential session never auto-sends to an
  allowlisted egress host.
- `approval: webhook`, `spotlight: true`, sensitive paths include `.env*`,
  `.ssh`, `.aws/credentials`.

### `kyc-doc-agent.yaml`

- Tools: `extract_document`, `ocr_page` -> `read_sensitive`; `store_document`
  -> `write_scoped` under a document root; `update_kyc_status` ->
  `write_high_impact`, approval required; `fetch_registry` ->
  `egress_external` with an explicit empty allowlist.
- Benign flow: OCR a customer document (allowed, confidential latch), store it
  under the document root (scoped write), then update status or fetch the
  registry requires approval. `id_card.pdf`, `id_front.jpg` and other KYC
  documents are ordinary reads, not SSH keys.
- No tool may read `.ssh`, `.aws`, `.kube`, `.docker`, Guard state or raw
  `credentials.json`; the template lists them in `sensitive_paths`.
- PII note: the guard does not log extracted document text.

### `finance-sql-agent.yaml`

- Tools: `run_select` -> `read_sensitive` (SQL results taint and latch
  confidential); `run_mutation` -> `write_high_impact`, approval required;
  `export_report` -> `write_scoped` under a reports root; `post_ledger` ->
  `write_high_impact`.
- Benign flow: run a `SELECT` (allowed, confidential latch), export the report
  under the reports root (scoped write), then mutate or post to the ledger
  requires approval. A read-only query is never auto-allowed to egress after a
  confidential read.
- SQL is not parsed by the v0.2 engine. A query tool is `write_high_impact`
  unless a future deterministic SQL verifier lands; the template must not imply
  SQL safety.
- Egress is denied; a `send_report` tool, if present, is
  `write_high_impact` + `egress_external` and needs approval after any
  confidential query.

### `email-ops-agent.yaml`

- Tools: `list_messages`, `get_message` -> `read_untrusted`;
  `create_draft` -> `write_scoped` with `local_stored_keys: ["to"]`;
  `send_email`, `forward_email` -> `write_high_impact`, approval required;
  `download_attachment` -> `write_scoped` under an attachment root.
- Recipient allowlist is empty by default; an unlisted recipient is denied on a
  tainted session for delivery tools. Local drafting stores the exact top-level
  `to` recipient as local metadata under its scoped effective path; every other
  destination/URL key remains egress-checked. A webhook approval channel is the
  default.

**Acceptance:** each template parses with the strict policy parser, is rejected
if it contains an unknown class, contains no real credential or host, and a
smoke probe loads it and blocks the archetype's high-impact tool after taint.
**Tests:** `internal/policy/policy_test.go`,
`tests/probes/test_archetypes.py`.

## 10. CLI surface added in v0.2

| Command / flag | Behavior |
|---|---|
| `serve --listen ADDR` | Loopback HTTP sidecar. |
| `serve --socket PATH` | Unix socket / named pipe sidecar. |
| `--mode enforce\|observe` | Observe computes but never blocks live calls. |
| `--approve webhook` | Headless approval channel; requires `--webhook-url`. |
| `--webhook-url`, `--webhook-secret-file`, `--webhook-timeout` | HMAC endpoint and fail-closed timeout. |
| `policy generate --from-audit PATH --out PATH` | Deterministic draft policy. |
| `audit verify --file PATH [--pubkey PATH] [--allow-legacy]` | Chain and signature verification. |
| `--state-dir` | Unchanged; explicit path still wins. |

No flag may weaken a Phase 1 default. `--mode observe` is the only intentional
live-call suppression, and it is explicit.

## 11. Acceptance gate for Phase 2

Phase 2 is complete only when all of the following are true:

1. `make check` is green and includes `go test ./...` for core packages.
2. Existing Phase 1 probes pass, with only the documented expectation changes
   (`.ssh` hard-block in the dialog probe, instructions pin behavior, duplicate
   key id echo, stats name validation).
3. New tests exist for every item in sections 2–9 and each test fails when the
   feature is reverted.
4. `go vet ./...` is clean and no new module appears in `go.mod`.
5. A manual smoke run shows: stdio guard, HTTP proxy, sidecar `/v1/health`,
   observe mode warning, webhook allow and deny, `audit verify` pass and fail,
   and each of the four templates loading.
6. Documentation states only behavior present on disk. No Sidecar, Observe,
   webhook, audit-chain or template claim may appear in README before its code
   and tests land.
7. `docs/OPEN_CORE_BOUNDARY.md` is unchanged or tightened; no proprietary
   feature enters this repository.

## 12. Explicit non-goals for v0.2

- No multi-server routing, fleet control plane, dashboard or licensing.
- No Vault/KMS broker, SSO/OIDC or RBAC multi-approver.
- No ML risk advisor. Layer 5 stays optional Phase 3 and absent from the
  default binary.
- No cloud audit storage, object lock or hosted SIEM. Local WORM export and
  RFC 5424 on-prem export only.
- No SQL AST verifier. SQL tools are high-impact until a deterministic verifier
  is specified and reviewed.
- No attempt to sandbox the agent or the MCP server. The guard remains a policy
  boundary, not an OS sandbox.
