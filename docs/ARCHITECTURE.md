# Sylenix Guard Architecture

This document describes the code on disk now. It is descriptive, not a
roadmap. The active scope is [`V02_NON_CODING_MVP.md`](V02_NON_CODING_MVP.md);
the historical POC record is [`archive/POC_SPIKE.md`](archive/POC_SPIKE.md);
the licensing boundary is [`OPEN_CORE_BOUNDARY.md`](OPEN_CORE_BOUNDARY.md).

## 1. Shape of the system

The Guard is one Go binary (`cmd/sylenix-guard/main.go`, package `main`) built
with the standard library only and `CGO_ENABLED=0`. The optional team policy
and audit-shipper code lives in in-repo packages under `teams/`. A second
binary, `teams/cmd/sylenix-teams`, is the small policy/collector service built
from those packages.

Guard supports two transports for exactly one MCP server per process:

```text
stdio:
MCP host  <--- stdin/stdout --->  sylenix-guard  <--- child stdin/stdout --->  MCP server
                                      |
                                      +--- child stderr inherited
                                      +--- state dir: pins, audit, control files

Streamable HTTP:
MCP client <--- HTTP/SSE --->  sylenix-guard  <--- HTTP/SSE --->  remote MCP server
                                      |
                                      +--- state dir: pins, audit, control files
```

Both transports share `prepareGuard` and the same decision core. The guard
reads one JSON-RPC message, inspects or rewrites it, forwards it, and returns
responses after sanitisation. `initialize` is **not** passed through unchanged:
non-empty `instructions` are pinned and may taint the session, and invisible
characters are stripped from `instructions`, `description` and `title` fields.
The guard does not negotiate or enforce an MCP protocol version. The stdio
self-test uses `2025-06-18`; the HTTP probes use `2025-11-25`.

A third topology, the local Sidecar Check API for non-MCP agents, is
implemented by `sylenix-guard serve` and `internal/sidecar`. It binds loopback
HTTP (or a Unix socket on macOS/Linux) and exposes `/v1/check`, `/v1/ingest` and
`/v1/health`. Its decision core is `internal/engine`; the CLI is
`cmd/sylenix-guard/main.go` plus `phase2.go`.

The v0.2 stdlib-only packages are:

| Package | Role |
|---|---|
| `internal/engine` | Pure check/ingest decisions, isolated sessions, path/egress classification, observe projection |
| `internal/policy` | Strict YAML/JSON v0.2 policy parser, capability classes, Ed25519 signing |
| `internal/audit` | Hash-chained JSONL writer with restart continuation and `Verify` |
| `internal/observe` | Privacy-preserving shadow record writer (opaque `dir_bucket`) |
| `internal/generate` | Deterministic `policy generate --from-audit` |
| `internal/approval` | Deny/dialog/webhook channels with HMAC request and response signing |
| `internal/sidecar` | `/v1/check`, `/v1/ingest`, `/v1/health` server |

The same binary contains the non-proxy subcommands: `install`, `uninstall`,
`policy` (including `policy generate`), `pins`, `keys`, `allow`, `doctor`,
`clear-taint`, `stats`, `audit`, `serve`, and `version`; `proxy` is a transport
subcommand. `main` dispatches a known
subcommand before parsing stdio proxy flags. `version`, `--version` and
`-version` print the build string and return before any server-launch path.

### 1.1 Streamable HTTP proxy mode

`proxy` is a separate transport front end over the same decision core:

- `--listen` defaults to `127.0.0.1:8080`; an empty host or `localhost` is
  normalized to `127.0.0.1` (`normalizeListenAddr`).
- `--upstream` is required and must be an absolute `http` or `https` URL. Its
  query string is forwarded to the upstream but redacted from logs and audit
  events (`redactURL`).
- `POST` carries one JSON-RPC message. `GET` opens the optional server-to-client
  SSE stream. `DELETE` terminates the upstream session. `OPTIONS` answers
  locally (`ServeHTTP`).
- `Origin` and `Host` are checked before any request is forwarded. The request
  `Host` must be loopback or the exact `--listen` address, with a matching port
  for a non-loopback address. Missing Origin is allowed; loopback origins and
  the request host are allowed; anything else gets HTTP 403
  (`originAllowed`, `hostHeaderAllowed`).
- Request headers are copied end to end except hop-by-hop headers, `Host`,
  `Content-Length`, `Accept-Encoding`, and `Origin` (`copyRequestHeaders`).
  `Authorization`, `Cookie`, `Mcp-Session-Id`, `MCP-Protocol-Version` and
  `Last-Event-ID` therefore reach the upstream. Header values are never logged.
- `Mcp-Session-Id` is passed through in both directions. The proxy does not
  mint, store or persist session IDs. This works with the session-bearing MCP
  2025-11-25 revision and with the stateless 2026-07-28 shape.
- Upstream `application/json` bodies are inspected by `fromServer` and returned
  as JSON. `text/event-stream` bodies are parsed event by event, inspected by
  `fromServer`, and re-emitted as SSE (`streamSSE`). SSE comments, `event:`,
  `id:`, `retry:` and multi-line `data:` fields are preserved.
- A blocked host message returns a JSON-RPC error immediately without contacting
  the upstream (`handlePost`). A notification the guard drops gets HTTP 202.
- Upstream failures and oversized frames fail the pending request with
  `UPSTREAM_ERROR`, `SERVER_FRAME_TOO_LARGE` or `SERVER_STREAM_CLOSED` rather
  than leaving the client waiting (`failOne`, `finishPending`).

The legacy HTTP+SSE transport from 2024-11-05 is not implemented. `install`
skips remote config entries and `doctor` reports them as `REMOTE_NOT_COVERED`;
the finding points at manual `proxy` configuration.

### 1.2 Signing policy and pin stores

Signing is an Ed25519 detached-signature layer over the exact bytes of
`policy.yaml` and `pins-<name>.json`:

- `keys init` generates a PKCS#8 private key and PKIX public key
  (`runKeysCommand`). The default path is outside the state directory,
  `~/.sylenix-keys/policy-signing.key`; a key inside the configured state
  directory is refused. The private key is written `0600` and the command warns
  that anyone who can read it can loosen Guard.
- `policy sign --policy PATH --key PATH` validates the policy and writes
  `policy.yaml.sig`, a raw 64-byte signature (`runPolicySignCommand`,
  `signFileDetached`). `policy verify` and `pins sign` / `pins verify` cover
  diagnostics and pre-signing.
- `--policy-pubkey` loads the verification key; `--policy-key` loads the private
  key, derives its public key and enables signing of new pin stores. If both are
  set, the public keys must match (`loadGuardSigningKeys`).
- Policy verification happens in `loadPolicyForRun` before parsing. Pin
  verification happens in `loadPins` before JSON parsing and hash validation. A
  missing, truncated, wrong-key or changed signature returns an error and exits
  2.
- `savePins` signs the exact JSON bytes before writing the store. Without a
  private key but with verification enabled it keeps pins in memory and does not
  write an unsigned store. `--reset-pins` removes both the pins and the `.sig`.
- `writePolicyFile` and `writeDefaultPolicyFile` remove a stale policy signature
  after any canonical rewrite, so `install` and `allow` leave a fail-closed
  missing signature rather than a valid-looking stale one.

Signatures detect modification, not rollback: an older signed policy/pin pair
can be restored. The private key is only as safe as its file permissions and the
machine account; there is no HSM or remote signer in this repo.

### 1.3 Sidecar Check API (v0.2)

`serve` loads a v0.2 policy (`internal/policy`), builds an `engine.Config`, and
starts `internal/sidecar` on loopback HTTP (`--listen`, default
`127.0.0.1:7070`) or a Unix domain socket (`--socket`, AF_UNIX on Linux, macOS
and modern Windows). It exposes:

- `POST /v1/check`: strict JSON with duplicate/fold-key rejection. Returns the
  plain decision object (`decision` is only `allow` or `deny`, plus `rule`,
  `reason`, `tainted`, `confidential`, `classes`, `approval_id`). A configured
  approval channel is waited on before the response; failure is
  `APPROVAL_DENIED`.
- `POST /v1/ingest`: latches taint/confidentiality and returns sanitized text.
  The raw content is never logged.
- `GET /v1/health`: status, version, mode and uptime only.

Sessions are keyed by `(agent_id, session_id)` and isolated. Empty
`session_id` is HTTP 400 `UNPARSEABLE_CALL`. The map defaults to 10,000
sessions and a 24-hour idle TTL; only idle sessions are evicted, and a full
active map is HTTP 503 `SESSION_LIMIT`. `--mode observe` calls the engine's
`Observe` path, which returns allow and records the shadow decision.

`--approve webhook` uses `internal/approval`: HMAC-SHA256 over
`timestamp\nnonce\nbody`, a signed response over `request_id\ndecision`,
redirects disabled and a fail-closed timeout. Network targets in the payload are
host/domain only; the request never carries a URL query, body, SQL or
credential.

The sidecar opens its own `audit-<name>.jsonl` through `internal/audit` and
records sanitized `check`/`ingest` rows (decision, rule, latches, tool,
argument key names, and no values). In observe mode it records the shadow row
through `internal/observe` instead, with `mode`, `would_block`, `would_taint`,
`would_rule` and the opaque `dir_bucket`.

### 1.4 Ordinal audit chain

`internal/audit` writes one canonical JSON object per line with `seq`,
`prev_hash`, `hash` and an optional Ed25519 `sig`. On open it reads the tail
under the writer lock and resumes `seq = last.seq + 1`, `prev_hash = last.hash`.
A corrupt/truncated tail or an unchained legacy file fails closed. `audit
verify` recomputes every hash, checks `seq` and `prev_hash`, and optionally
verifies signatures. `--allow-legacy` inspects an unchained file without
claiming tamper evidence.

### 1.5 Engine-sharing status (be explicit)

The v0.2 Sidecar uses `internal/engine` end-to-end. The legacy MCP stdio/HTTP
path still has its Phase 1 decision loop in `cmd/sylenix-guard/main.go`. These
are **not** the exact same decision core yet. The shared and duplicated parts
are:

| Concern | Sidecar (`internal/engine`) | MCP stdio/HTTP (`main.go`) |
|---|---|---|
| Tool-call path classification | `engine.ScanArgsWithOptions` (policy `local_stored_keys` included conditionally) | Adapter calls the same engine function |
| Hard credential/protected list | `engine.IsHardSensitivePath` | Delegates to the same engine function (policy-added patterns remain hard in the bridge) |
| Hash-chained audit | `internal/audit` | `event()` writes through the same `internal/audit` writer |
| Webhook approval | `internal/approval` | `askWebhook` uses the same `internal/approval` client |
| Observe shadow decisions | `Engine.Observe` | `recordObserveTool` uses `Engine.Observe` for the shadow row only |
| Taint / clear / shared session files | In-memory `SessionState` | Phase 1 `Guard` latch plus `session-<hash>.taint` |
| `ConfidentialLatched` / trifecta | Implemented | **Not implemented**; `read_sensitive` normalizes to `read` in the legacy policy bridge |
| Grants, scratch, dialog | Not part of `internal/engine` | Phase 1 `Guard` logic |
| Sink decision order | `Engine.Check` | Phase 1 `fromHost` order |

Therefore:

- The MCP path is taint-only and does not enforce the v0.2 confidential latch.
- `--mode observe` in MCP mode records an engine shadow decision, but the live
  decision is still the Phase 1 bridge. Grants and dialog choices are not
  replayed into the shadow decision, so `would_block` is policy-level rather
  than a perfect replay of a live approval.
- The sidecar is the only mode that implements the full v0.2
  `read_sensitive`/`ConfidentialLatched` workflow.
- The transport-parity fix aligned tainted non-read egress hard blocks
  (`EGRESS_TARGET`, including destination keys such as `to`, before approval),
  scoped-write containment, protected-target rules, clean egress allowlist
  checks and the MCP observe-shadow policy projection. Policy
  `local_stored_keys` declarations are propagated to both decision paths and
  the observe-shadow engine snapshot, apply only to exact top-level declared
  keys inside effective path scope, and are dropped when `--allow-write-under`
  or team tightening removes that scope; unmarked tools retain the
  destination-key block. The cached MCP observe-shadow engine is invalidated
  when policy state is replaced so shadow decisions track policy refreshes.
  Remaining differences are the documented taint-only MCP confidentiality gap,
  normalized class labels, datamarking/sanitization output and stricter Sidecar
  pre-taint hard-sensitive checks; see
  [`TRANSPORT_PARITY_REVIEW.md`](TRANSPORT_PARITY_REVIEW.md) and
  [`EMAIL_DRAFT_LOCAL_ONLY_REVIEW.md`](EMAIL_DRAFT_LOCAL_ONLY_REVIEW.md).
- A future refactor should move `fromHost`/`fromServer`, taint/clear and the
  session latch into `internal/engine`, leaving `main.go` as transport and CLI.
  Until then, this bridge is a known architectural limitation, not a claim that
  both modes share one core.

## 2. Entry point and startup sequence

`main` is at `cmd/sylenix-guard/main.go`.

1. Subcommand dispatch. If `os.Args[1]` is a known subcommand, run it and exit.
   Otherwise fall through to stdio proxy mode.
2. Stdio flag parsing. `flag.Visit` records which flags were explicitly
   supplied, so flags override policy only when the operator set them.
3. Input validation and flag expansion:
   - `--approve` must be `deny` or `dialog` when explicitly set.
   - `--allow-write-under` becomes `[]scratchRule`, with `TOOL=DIR` support.
   - `--grant` becomes seeded in-memory grants, with `TOOL[:DIR]=DURATION`.
4. Name and state-directory defaults. The default name is the server command's
   basename; the default state directory is `~/.sylenix`. `--name` must pass
   `validDoctorName`: no path separators, `.`/`..`, surrounding whitespace or
   control/invisible characters.
5. State directory creation with mode `0700` and audit-log open with mode
   `0600`.
6. Signing-key load and `Guard` construction.
7. Policy resolution and application: explicit `--policy`, else
   `<state-dir>/policy.yaml`, else built-in defaults; signature verification when
   a key is configured; profile selection; flag overrides.
8. Server allowlist check before the child is launched. A refusal exits `2` and
   writes `SERVER_NOT_ALLOWED` to the audit log.
9. Pin-file load; an untrusted pin file exits `2` unless `--reset-pins`.
10. Child process start with stdin/stdout pipes; stderr is inherited.
11. `start` event, shared-session check, team poller start and clear-taint
    control loop.
12. Signal handler, then two long-lived goroutines: host-to-server and
    server-to-host.
13. Wait for the server-to-host loop and the child, stop the control loop, log
    the exit, and exit with the child's code.

The child is killed five seconds after either side closes its input, on a
signal, or when the guard shuts down.

Proxy mode shares steps 3 through 9 through `prepareGuard`. It then binds the
listener (`runProxyCommand`), starts the same clear-taint control loop, emits a
`start` event with `transport: streamable-http`, and serves HTTP until a signal
or listener error. It does not check the server-command allowlist because there
is no child command to launch; the allowlist is a launch-only control.

## 3. Main data structures

All in `cmd/sylenix-guard/main.go`:

| Type | Purpose |
|---|---|
| `Guard` | Per-process state: policy snapshot, taint, pending requests, pins, quarantines, grants, writers, audit shipper and drop counter |
| `guardOptions` | Shared startup configuration for stdio and HTTP |
| `frame` | `map[string]json.RawMessage` for one JSON-RPC object |
| `pendingReq` | Method and tool name for an outstanding request id |
| `scratchRule` | One `--allow-write-under` entry: optional tool plus directory |
| `grant` | One time-bounded approval: tool, optional directory, exact protected files, expiry, human/protected flags |
| `policyFile` | Strict on-disk policy schema |
| `policyState` | Immutable decision snapshot published atomically |
| `policyTool` | Per-tool class, extra path keys, allow paths, trust, explicit local_stored_keys recipient metadata declaration |
| `policyProfile` | Built-in classification table for a known server family |
| `guardFlagValues` | Common proxy flags registered by both dispatch paths |
| `sseEvent` | One parsed server-sent event |
| `proxyHandler` | HTTP transport state: Guard, upstream URL, HTTP client |
| `guardControl` | Clear-taint control-file implementation |

Concurrency boundaries:

- `Guard.mu` protects taint state, `pending`, `pins`, `quarantined` and `grants`.
  Policy maps are built before the goroutines start, then published through
  `atomic.Pointer[policyState]`.
- `Guard.outMu` serializes every write to the host's stdout. Proxy mode points
  `out` at `io.Discard`; responses go through the HTTP handler.
- `Guard.logMu` serializes local audit-log writes.
- `Guard.auditAlertMu` rate-limits stderr alerts for a failing audit log;
  `droppedAudit` is the in-memory count of lost local audit records.
- `serverGone` is an `atomic.Bool` set when the server's stdout closes.
- `sessionMu` caches the shared session latch by mtime and size.

## 4. Request path: host -> Guard -> server

In stdio mode the host reader is `readFrame`, called in the host goroutine. It
enforces the 10 MiB frame limit and a 64 MiB discard budget. Oversize host
frames are answered with `-32600 FRAME_TOO_LARGE` and id `null`; the connection
survives unless the line cannot be framed.

In HTTP mode the POST body is bounded by the same `maxFrame` and passed to the
same `fromHost` (`handlePost`). The explicit-allow branch sends the original
body to the upstream. Blocked requests get a JSON-RPC error body with HTTP 200;
notifications get HTTP 202. The HTTP transport never calls `Guard.write`.

`Guard.fromHost` decides every host frame:

1. **Batch frames**: top-level `[` is refused with `-32600
   BATCH_UNSUPPORTED`; not forwarded.
2. **Malformed JSON**: `-32700 UNPARSEABLE`, id `null`; not forwarded.
3. **Duplicate or fold-colliding keys**: `-32600 DUPLICATE_KEYS`, not
   forwarded. The reply echoes the parsed top-level `id` when that id is not
   itself duplicated (exact or case variant); otherwise it uses `id: null`.
   This is the N3 fix.
4. **Host responses to server requests**: a frame with no `method` is forwarded
   as a response without further inspection.
5. **Server already gone**: requests get `-32000 SERVER_STREAM_CLOSED`;
   notifications get no reply.
6. **Duplicate pending id**: `-32600 DUPLICATE_ID`, id `null`; the first
   request keeps its identity.
7. **Non-`tools/call` methods**: tracked by id, then forwarded.
8. **`tools/call` parsing**: missing or non-object `params`, or an empty tool
   name, gets `-32000 UNPARSEABLE_CALL`. Only the exact lower-case `name`,
   `arguments` and `params` keys are evaluated; the forwarded frame is rebuilt
   from the checked name and arguments.
9. **Quarantine**: a quarantined tool is blocked with `-32001
   MANIFEST_QUARANTINE`, even in a clean session.
10. **Clean session or read-class tool**: forwarded, with the tainted-read
    exception below and the clean-egress allowlist exception in the v0.2
    engine (an `egress`-class call must have allowlisted, non-ambiguous
    destinations even before taint). The class is `read` if the tool is in
    `--readonly`, a profile read default, or policy `class: read` (`classFor`).
11. **Tainted read-class tool**: the read stays prompt-free only for ordinary
    targets. `scanArgs` plus `hardSensitiveCall` must find no sensitive or
    hard-credential target; a protected credential target may use a grant or
    the dialog, but a hard-credential target is always `SENSITIVE_TARGET`.
12. **Tainted non-read call** is decided in this order:
    1. **`EGRESS_TARGET`**: any network-shaped argument, unless every parsed
       host is on the policy egress allowlist and none is on the denylist. Not
       dialog-approvable and not covered by a grant or scratch rule.
    2. **`SENSITIVE_TARGET`** for hard-sensitive paths, including the N1
       credential list. Not dialog-approvable, not grant-covered, not
       scratch-covered.
    3. **Protected persistence/agent-instruction target**: if the target is
       protected and approval mode is not `dialog`, block with
       `SENSITIVE_TARGET`. With `--approve dialog`, a non-hard protected target
       can reach a human.
    4. **Egress allowlist shortcut**: an `egress`-class tool whose every
       destination is allowlisted can run without a prompt, unless the call is
       ambiguous or protected.
    5. **Live grant** (`grantAllows`): only when there is no egress and no
       ambiguity. A protected grant matches only the exact canonical files it
       recorded; a non-protected grant requires every path to stay inside its
       directory (or be tool-wide with resolvable paths). Protected calls never
       use a non-protected grant.
    6. **Scratch write** (`scratchAllows`): no prompt while every path stays
       inside an `--allow-write-under` root. No recognizable path means no
       scratch shortcut.
    7. **Dialog** (`askHuman`): with `--approve dialog`, offer Deny / Allow Once
       / Allow Tool for 15m. A protected grant records the exact files; other
       grants record a directory scope. Both are held in memory.
    8. **Default deny**: `-32000 TAINT_SINK`.

A policy-blocked request gets an error frame only when it has an id;
notifications are dropped silently (`replyIfRequest`). Framing and duplicate-key
errors are returned with `id: null` even for a notification, because there is no
request identity to answer. Error data carries only a rule name (`errorFrame`).

## 5. Response path: server -> Guard -> host

In stdio mode the server reader is the same `readFrame` logic. Oversize server
frames cannot be inspected or matched to a request, so the guard latches taint,
fails every pending request with `-32000 SERVER_FRAME_TOO_LARGE`, and discards
the frame.

In HTTP mode JSON bodies are read with the same limit and passed to `fromServer`
(`handlePost`). SSE responses are parsed by `streamSSE`: each `data:` payload is
passed to `fromServer`, and the resulting message is re-emitted with its
`event:`/`id:`/`retry:` fields. A stream that ends without the pending response
gets a synthetic `SERVER_STREAM_CLOSED` error event (`finishPending`).

`Guard.fromServer` handles a server line:

1. **Unparseable server output**: forwarded unchanged and taints with origin
   `unparseable_server_output`.
2. **Server request or notification**: forwarded so the host can answer. If it
   carries text/resource content, the guard logs only the method and rule and
   latches with reason `TAINT_SERVER_REQUEST`. The check is
   `serverMessageHasContent`; `sampling/createMessage` and `elicitation/create`
   always count, other methods are inspected against content-key names.
3. **Response matching**: the id is removed from `pending`. An unmatched
   response is forwarded unchanged and taints with origin `unmatched_response`.
4. **`initialize`**: `inspectInitialize` pins non-empty `instructions`.
   First sight or a changed string taints with `TAINT_SERVER_INSTRUCTIONS`;
   unchanged instructions from a reviewed pin do not. A present non-string
   instructions value cannot be pinned and taints. `trust_metadata` disables
   this taint. See section 7.1.
5. **Definition lists (`tools/list`, `resources/list`,
   `resources/templates/list`, `prompts/list`)**: `inspectDefinitions` pins or
   quarantines tool, resource, resource-template and prompt definitions before
   the line is forwarded. First-sight metadata latches taint unless
   `trust_metadata` is set.
6. **`completion/complete`**: latches `TAINT_SERVER_COMPLETION` unless
   `trust_metadata` is set.
7. **`tools/call`, `resources/read`, `prompts/get`**: a `tools/call` result for
   a `--trust`ed tool is forwarded without taint or datamarking. Every other
   such result latches taint *before* the host can see it. `tools/call` results
   are datamarked when spotlighting is enabled; resource and prompt results are
   sanitised but not wrapped.
8. **Everything else** is forwarded unchanged.

For every response path, `stripServerMetadata` removes invisible characters
from `instructions`, `description` and `title` strings before forwarding.

`datamark` removes invisible characters from every string and key in every
result item, neutralises forged `<untrusted_tool_result>` markers
case-insensitively (including fullwidth brackets), wraps each `text` item as:

```text
<untrusted_tool_result origin="..." integrity="untrusted">
...
</untrusted_tool_result>
```

It prefixes embedded resource text with `[untrusted resource from ...]`, and
strips invisible characters from `structuredContent` without wrapping the
structured value. If the result shape is not the expected object/content array,
it returns the original line; taint has already been latched.

## 6. Taint lifecycle

Taint begins clean in each new guard process unless a shared session latch
exists for its session key. The local latch is in memory; the shared latch is
`session-<sha256(key)[:32]>.taint` in the state directory, mode `0600`.

**Set** by `latch` / `latchReason`. The first local latch records the origin,
emits `taint_latched`, and writes the shared latch (origin server, origin,
timestamp, key hash, parent PID/start when available). Later latches only set
the boolean.

**Adopted** by `sessionTainted` when the shared latch exists but this process is
not locally tainted. Adoption sets the local latch and emits `taint_adopted`
with `origin_server`. The shared file is cached by `os.Stat` mtime and size; a
file that exists but is unreadable, corrupt or from a different key hash is
treated as tainted.

**Session keys.** The stdio default is `<parent-pid>-<parent-start-time>`; PID
reuse is protected by the start time. `--session` or `SYLENIX_SESSION`
overrides it. The HTTP proxy has no MCP host parent, so its default is
`proxy-<pid>-<start-time>`; an explicit session key can share taint with stdio
Guards. All Guard processes launched by one client with the same key share the
latch (F1). Separate clients are separate sessions unless they choose the same
key. `gcStaleSessionFiles` removes latches whose recorded parent is gone.

Triggers:

| Trigger | Code |
|---|---|
| Untrusted `tools/call` result | `fromServer`; `--trust` bypasses only this branch |
| `resources/read` or `prompts/get` result | `fromServer` |
| Unparseable server stdout line | `fromServer` |
| Server response whose id matches no pending request | `fromServer` |
| Server request/notification carrying content | `serverMessageHasContent` |
| Oversize server frame | server reader / `streamSSE` |
| First-sight or changed `initialize.instructions` | `inspectInitialize` |
| First-sight definition metadata | `inspectDefinitions` |
| `completion/complete` values | `fromServer` |

**Cleared** only by `clearTaint`, called only from the human-approved clear-taint
control path. A successful clear removes the shared latch, writes a clear marker
with the request id, and emits `CLEAR_TAINT` with `who`, `method: dialog` and a
request id. Every other Guard in the session sees the marker in its control loop,
drops its local latch and emits `clear_taint_adopted`. A Guard never deletes the
shared latch on its own. The clear does not revoke grants, quarantines or the
server process. MCP tool calls, host methods, server messages and environment
variables cannot clear the latch.

The `clear-taint` CLI writes a nonce- and guard-start-bound request file into
the state directory and waits for the running guard's result. The guard polls
every 200 ms, validates version, nonce, start time, request age and request id,
then shows an OS dialog (`askClearTaint`). Denial, timeout or an unavailable
dialog keeps the latch.

## 7. Pinning, quarantine and metadata

### 7.1 Initialize instructions (N2)

`initialize.instructions` is pinned as `instructions:initialize`:

- A non-empty string is SHA-256 hashed and stored in the pin store with a
  human-reviewable copy of up to 4,096 runes.
- First sight emits `instructions_pinned` and latches
  `TAINT_SERVER_INSTRUCTIONS`.
- A changed string emits `instructions_changed`, replaces the pin, resets
  `reviewed` to false, and latches.
- An unchanged string does not taint once a human has approved the pin with
  `sylenix-guard pins review --name <server>`. An unchanged but unreviewed pin
  keeps latching.
- A present but non-string instructions value cannot be pinned, emits
  `instructions_unpinned`, and taints.
- `servers.<name>.trust_metadata: true` keeps its existing meaning: it disables
  all metadata/instruction taint for that server. Pins are still recorded.
- `--reset-pins` removes the pin, so the next initialize is first sight again.

This lets a legitimate server ship instructions without forcing the operator to
disable description pinning as well; the operator reviews the instructions pin.

### 7.2 Tool and other definition pinning

On each definition-list response, `inspectDefinitions` does the following for
each item with a usable identity (tool `name`, resource `uri`, resource
template `uriTemplate`, prompt `name`):

1. Marshal the decoded definition to JSON. Go sorts map keys, so the encoding is
   stable for the same decoded value.
2. SHA-256 the encoding and hex-encode it.
3. Compare with the pin map (`old, seen := g.pins[pinKey(kind, name)]`).
4. Quarantine if the definition contains invisible characters
   (`containsInvisible`) or if a previously seen definition now has a different
   hash.
5. Otherwise remove any old quarantine, and on first sight store the hash and
   description and emit `<kind>_pinned`.
6. If a legacy pin has no description and metadata appears now, record the
   description; latch unless the pin is already reviewed or `trust_metadata` is
   set.
7. If a first-sight or newly recorded definition has description/title metadata
   and `trust_metadata` is not set, latch `TAINT_SERVER_METADATA` before the
   host sees it.

Quarantine is a key-to-reason map. A quarantined definition is blocked before
taint is considered for `tools/call`; resource and prompt definitions are not
call paths, so the guard latches metadata taint instead of pretending they can
be blocked. If a later list returns the original pinned definition again, the
quarantine entry is removed.

The pin file is `pins-<name>.json`, pin-store version 2:

```json
{
  "version": 2,
  "pins": {
    "instructions:initialize": {"kind": "instructions", "name": "initialize", "description": "...", "sha256": "..."},
    "tool:read_file": {"kind": "tool", "name": "read_file", "description": "...", "sha256": "...", "reviewed": true}
  }
}
```

`loadPins` treats a missing file as first use, but refuses to start if the file
exists and is unreadable, is not a JSON object, has an unsupported version, has
an unknown kind or a key that does not match its kind/name, or has a value that
is not a 64-character hex SHA-256. `--reset-pins` deletes the file and logs
`pins_reset`. `savePins` writes indented JSON atomically and, when a private key
is configured, a detached signature. A write or rename failure is returned to
the caller, which emits `pins_save_failed` and a stderr alert; it is no longer
silently discarded (#23). `pins review` can approve or reject any pin kind and
re-signs a signed store when `--policy-key` is supplied.

## 8. EGRESS and SENSITIVE classification

Classification for a `tools/call` happens in `scanArgs`; the tainted read path
also runs `scanArgs` plus `hardSensitiveCall`, so a read tool cannot fetch a
credential that a write would refuse.

The argument key sets are fixed:

- `contentKeys` are never treated as paths or network targets.
- `urlKeys` always imply egress.
- `destinationKeys` imply egress even for a bare hostname.
- `pathKeys` are the only values treated as paths for grants and scratch rules.
  Policy `path_keys` can add per-tool keys.
- `egressSchemes` covers `http`, `https`, `ftp`, `ftps`, `sftp`, `ssh`, `smb`,
  `nfs`, `ws`, `wss`, `mailto` and `file`.

For a string value, `scanArgs` checks in order: content key, URL/destination key
or URL/URI/IP shape, path key, host:port shape, protected target, sensitive
path, hard credential path, then path-like or path-syntax ambiguity. An
ambiguous non-content value disqualifies grants and scratch rules but does not
itself produce an error. The hard-credential check also catches a credential
store placed under an unknown key, so it cannot ride an ambiguous fast path.

When the trusted policy declares `local_stored_keys` on a `write_scoped` tool
with non-empty `allow_paths`, only the exact top-level string value under the
listed reviewed recipient key (`"to"`) is treated as locally stored metadata
and skipped before egress classification; the exemption is applied only when
the call is unambiguous and all its path arguments resolve inside the
effective allow-path scope (after flag/team tightening). Nested objects,
arrays, case variants, unknown keys, unknown-key URL/path-shaped values, other
destination/URL keys and every other tool retain the checks above. The exposed
policy schema is restricted to this reviewed key list, and validation rejects
legacy `write`, other classes, missing/empty paths and invalid declarations.
See [`POLICY.md`](POLICY.md#local-stored-recipient-metadata-local_stored_keys).

Sensitive matching:

- `defaultSensitivePaths` contains `.git`, `.env*`, `id_rsa*`,
  `id_ed25519*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, and config files such as
  `go.mod`, `package.json`, `Makefile`, `Dockerfile`, `pyproject.toml`.
- Policy `sensitive_paths` are merged with the defaults; defaults cannot be
  removed.
- `isSensitivePathParts` checks every path component and the basename,
  normalizes both slash directions, and strips invisible characters before
  matching.
- Protected agent-instruction, credential and persistence targets are a
  separate table: `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, Cursor/Windsurf rules,
  `.claude`, `.codex`, `.gemini`, `.continue`, MCP/editor config, CI workflows,
  `.ssh`, `.gitconfig`/`.git/config`, shell startup, fish, desktop autostart,
  `.npmrc`/`.pypirc`/`.netrc`, cron, launchd, systemd user units, Windows
  Startup, and Guard's state/key directories.
- `.git` itself, including `.git/hooks`, and everything under `.ssh` are
  hard-sensitive and never dialog- or grant-approvable.

The N1 hard-credential list is `isHardCredentialPath`, enforced through
`isHardSensitivePath` for both tainted reads and sinks. It blocks, at any depth
and case-insensitively:

1. `.aws/credentials`
2. `.git-credentials`
3. `.docker/config.json`
4. `.kube/config`
5. `.pgpass`
6. `.config/gh/hosts.yml`
7. everything under `.gnupg/`
8. `terraform.tfstate`
9. `service-account.json`
10. `credentials.json`
11. `secrets.yaml`
12. `*.kdbx`
13. everything under `.ssh/`
14. SSH private-key prefixes: `id_rsa*`, `id_ed25519*`, `id_ecdsa*`,
    `id_dsa*`, `id_xmss*`, `id_sk_*`, excluding `.pub`

Business KYC names such as `id_card.pdf` and `id_front.jpg` are ordinary reads.
There is no bare `id_*` wildcard.

Path comparison uses `canonicalPath`, which makes the path absolute without
cleaning `..` before symlink resolution, then resolves the longest existing
prefix. `inside` re-resolves the approved root, compares filesystem case
sensitivity, rejects environment/drive-relative/control-character forms, and
checks the resolved target is inside the root. This is a check, not a sandbox; a
race between check and write remains possible.

`scan.egress` hosts are matched textually against policy allow/deny patterns.
DNS is not resolved, redirects are not followed, and the actual connection is
not inspected.

Policy classes are `read`, `write`, `exec` and `egress`. `write` and `exec` are
both sinks after taint; `egress` gets the additional allowlisted-host shortcut.
Unknown tools default to `exec` (`classFor`). Built-in profiles pre-classify
common servers and are selected by command/package token or `--name`; policy
entries then override individual tools.

## 9. CLI flags and the code they reach

### 9.1 Common proxy flags

The stdio path defines these in `main`; the HTTP path defines the same names
through `registerGuardFlags` and `runProxyCommand`.

| Flag | What it reaches |
|---|---|
| `proxy --listen` | `normalizeListenAddr`; default `127.0.0.1:8080`; empty/`localhost` host becomes `127.0.0.1`; `net.Listen`. |
| `proxy --upstream` | URL validation, `resolveUpstream`, HTTP client request, redacted audit field. Auth headers are copied by `copyRequestHeaders`. |
| `--name` | `validDoctorName`; default from command basename or `defaultProxyName`; audit filename, policy server lookup, pin filename, clear-taint control hash, `start` event. |
| `--state-dir` | Default `~/.sylenix`; `MkdirAll`, audit file, policy autoload, pin file, control/request/result files. |
| `--policy` | `loadPolicyForRun`, strict parse, validation, `applyPolicy`, deprecation notes. Explicit path wins over `<state-dir>/policy.yaml`. |
| `--policy-pubkey` | `loadGuardSigningKeys`; policy verification; pin verification. The key path is not logged. |
| `--policy-key` | `loadGuardSigningKeys`; pin signing in `savePins`; policy verification with the derived public key. Never logged. |
| `--readonly` | `applyPolicy` sets `readonly` and `readonlyOverride`; `classFor` returns `read`. Tainted reads still run the sensitive/hard-credential scan. |
| `--trust` | `applyPolicy`; `fromServer` skips taint and datamarking for trusted `tools/call` results. Replaces policy trust entries when explicitly set. |
| `--approve` | `deny` or `dialog`; protected-target handling; dialog branch; `askHuman`; default deny. |
| `--no-spotlight` | `applyPolicy` sets `spotlight`; `fromServer` skips `datamark` for `tools/call`. It does not skip resource/prompt sanitisation. |
| `--reset-pins` | `loadPins` removes the pin file and signature, logs `pins_reset`, then repins. |
| `--allow-write-under` | Repeatable `stringList`; parsed into `scratchRule`, canonicalized at startup; scratch branch; `scratchAllows`; protected/hard checks on relative names. |
| `--grant` | Repeatable `stringList`; seeded in-memory grants; `grantAllows`; protected calls ignore non-protected grants; dialog grants record exact files for protected targets. |

### 9.2 Subcommand flags

| Command | Flag | What it reaches |
|---|---|---|
| `install` | `--yes`, `--dry-run`, `--policy`, `--state-dir` | Config/policy writes, dry-run diff, pinned wrapper policy path and state dir. |
| `uninstall` | `--yes`, `--dry-run` | Same `runConfigCommand` path. |
| `allow` | `--policy`, `--state-dir`, `--yes` | `policyWritePath`, `loadPolicyForUpdate`, `writePolicyFile`. |
| `version`, `--version`, `-version` | none | Prints `sylenix-guard <version> (<commit>, <go version>)`. |
| `policy` | positional `validate <file>`, `sign`, `verify`, `print-default` | Strict policy checks and detached signing. |
| `keys` | `init --out`, `--key`, `--force`, `--state-dir` | Ed25519 keypair generation; refuses a key inside the state dir. |
| `pins` | `sign`/`verify`/`review --name`, `--state-dir`, `--key`, `--pubkey`, `--policy-key` | Signs, verifies or interactively reviews `pins-<name>.json`; review can mark `instructions:initialize` and every other pin. |
| `doctor` | `--json`, `--policy`, `--state-dir`, `--require-signatures` | Config/policy/pin audit; reports unverified signed files as findings. |
| `clear-taint` | `--name`, `--state-dir` | Control lookup and human dialog. |
| `stats` | `--name`, `--file`, `--state-dir` | Reads `<state-dir>/audit-<name>.jsonl`; `--name` must pass `validDoctorName` (N4/#22 fix). |
| `proxy` | `--listen`, `--upstream`, plus common flags | Streamable HTTP transport. |

Flag/policy precedence in `applyPolicy`: `--approve` overrides `approval`,
`--no-spotlight` overrides `spotlight`, `--readonly` replaces policy and profile
read classes, `--trust` replaces policy trust, and `--allow-write-under`
replaces policy `allow_paths`. `--grant` is flag-only.

### 9.3 Team and audit flags

These flags exist only on Guard. `install` and `doctor` do not know about them.

| Flag | Meaning |
|---|---|
| `--team-url URL` | HTTPS policy endpoint. Must be absolute `https`, no userinfo, query or fragment. Requires `--team-pubkey`. Plain HTTP is refused. |
| `--team-token-file PATH` | File containing the team bearer token; falls back to `SYLENIX_TEAM_TOKEN`. Whitespace is rejected. Never logged. |
| `--team-pubkey PATH` | Ed25519 public key used to verify the team policy envelope and cache. Required with `--team-url`. |
| `--team-ca PATH` | Optional extra CA PEM, appended to system roots, for the team service. |
| `--team-interval DURATION` | Pull interval, default `15m`; must be positive. |
| `--audit-url URL` | HTTPS collector endpoint for sanitized audit events. Required to enable shipping. |
| `--audit-token-file PATH` | Collector token file; falls back to `--team-token-file`, then `SYLENIX_TEAM_TOKEN`. |
| `--audit-ca PATH` | Optional extra CA PEM; falls back to `--team-ca`. |
| `--audit-id ID` | Machine/worker identifier attached as `developer_id` in the current shipper schema; default `user@host`. Invalid characters become `-`. |
| `--audit-interval DURATION` | Maximum batch wait, default `5s`; must be positive. |
| `--audit-batch N` | Events per batch, default `50`; must be positive. |

Team mode behavior (`newTeamPolicyRuntime`, `applyTeamPolicy`):

- Fetches once before the first policy load, then every `--team-interval`.
- Requires a valid Ed25519 signature over the policy and a valid policy parse.
- Caches the last good policy and signature as
  `<state-dir>/team-policy-<name>.yaml` and `.sig`; a fetch failure falls back
  only to a re-verified cache, otherwise startup fails closed.
- A rejected refresh keeps the last good in-memory policy and records
  `team_policy_rejected`.
- Local policy and local flags can only tighten the team policy. Loosening
  fields are ignored and recorded in `team_policy_loosen_ignored`.
- Team mode drops local `--grant` seeds.
- `trust_metadata` is per-server (`servers.<name>.trust_metadata`), not a
  top-level policy field.
- Refreshes publish a superset of sensitive patterns before swapping the policy
  snapshot, then narrow to the new list, so a request never sees fewer patterns
  than either policy.

### 9.4 `sylenix-teams` binary

`teams/cmd/sylenix-teams` is built by `make build` as `bin/sylenix-teams` (and
`.exe` on Windows). It has three commands plus `version`:

| Command | Flags | Purpose |
|---|---|---|
| `serve` | `--listen` (default `127.0.0.1:8443`), `--tls-cert`, `--tls-key`, `--tokens`, `--pubkey`, `--data-dir` | HTTPS-only policy service, audit collector, dashboard and evidence export. All flags except `--listen` are required. |
| `token hash` | `--team NAME` | Reads a token from stdin, prints `<team>:<sha256-hex>`; only hashes are stored in the token file. |
| `publish` | `--url`, `--policy`, `--signature`, `--token-file`, `--ca`, `--pubkey`, `--timeout` | Signs/verifies and PUTs a policy envelope over HTTPS; refuses redirects. |
| `version` | none | Prints `sylenix-teams 0.1.0`. |

The server exposes `GET/PUT /v1/policy`, `POST/GET /v1/events`,
`GET /v1/events/syslog` (RFC 5424), `GET /v1/export.csv`,
`GET /v1/export.pdf` and `GET /dashboard`. It stores one policy per team and
only SHA-256 token hashes. There is no plaintext HTTP mode. See
[`teams/README.md`](../teams/README.md) for the full behavior.

`teams/` is frozen legacy/minimal reference code per the open-core boundary. No
new commercial enterprise feature belongs there.

### 9.5 v0.2 commands and flags

| Command / flag | Behavior |
|---|---|
| `serve --listen ADDR` | Loopback HTTP sidecar; default `127.0.0.1:7070`. |
| `serve --socket PATH` | Unix domain socket (AF_UNIX) on Linux, macOS and modern Windows. |
| `serve --policy PATH --name NAME` | Loads a strict v0.2 policy and one server entry. |
| `serve --approve deny\|webhook` | Webhook requires `--webhook-url` and a secret file or `SYLENIX_WEBHOOK_SECRET`. |
| `serve --max-sessions N --session-ttl D` | Bounds the isolated session map. |
| `--mode enforce\|observe` | Observe never blocks live calls; it records shadow decisions. |
| `--audit-key PATH` | Ed25519 per-record audit signatures. |
| `policy generate --from-audit PATH [--out PATH]` | Deterministic draft policy. |
| `audit verify --file PATH [--pubkey PATH] [--allow-legacy]` | Chain and signature verification. |
| `--webhook-url`, `--webhook-secret-file`, `--webhook-timeout` | HMAC approval channel for MCP and sidecar. |

## 10. State on disk

Default state directory in this tree: `~/.sylenix`. If only
`~/.sylenix` exists, the guard keeps using it and prints a one-time warning;
it never copies, deletes or chmods either directory. If both exist, the new
directory wins and the legacy one is named in a warning. The directory is
created with `0700`, but an existing directory is not chmod-ed.

| File | Format | Mode | Lifecycle / code |
|---|---|---|---|
| `audit-<name>.jsonl` | One canonical JSON object per line. Base fields: `seq`, `ts`, `server`, `event`, `prev_hash`, `hash`, optional `sig`; event-specific fields include `tool`, `rule`, `arg_keys`, `origin`, `class`, `granted`, `scope`, `source`, `version`, `profile`, `command`. Never argument values. | `0600` on create | Opened through `internal/audit`, which resumes `seq`/`prev_hash` from the tail and fails closed on a corrupt or legacy tail. Written by `event`; no rotation or fsync. A write failure increments `droppedAudit` and emits a rate-limited stderr alert (#23). |
| `pins-<name>.json` | Pin-store version 2: `pins` map keyed by `kind:name`, with kind `tool`, `resource`, `prompt`, `resource_template` or `instructions`, description, SHA-256 and optional `reviewed`. | `0600` | `pinsPath`; `loadPins`; `savePins`; atomic temp+rename. Write/rename failure is returned and alerted. |
| `pins-<name>.json.sig` | Raw 64-byte Ed25519 signature over the exact pin-file bytes. | `0600` | Written by `savePins` when `--policy-key` is set; verified by `loadPins`; removed by `--reset-pins`. |
| `policy.yaml` | Version-1 YAML strict subset or JSON. Schema: version, profile, approval, spotlight, sensitive_paths, egress allow/deny hosts, allowlist, `servers.<name>.trust_metadata`, servers/tools. | `0600` when written by Guard | Auto-loaded from state dir or `--policy`; strict parse/validation; canonical write drops comments and stale signatures. |
| `policy.yaml.sig` | Raw 64-byte Ed25519 signature over the exact policy bytes. | `0600` | Written by `policy sign`; verified at startup; removed by `install`/`allow` rewrites. |
| `~/.sylenix-keys/policy-signing.key` | PKCS#8 PEM Ed25519 private key. | `0600` | `keys init` default path, outside the state dir; never read by `doctor`. |
| `~/.sylenix-keys/policy-signing.key.pub` | PKIX PEM Ed25519 public key. | `0600` | Written by `keys init`; pass with `--policy-pubkey`. |
| `team-policy-<name>.yaml`, `.sig` | Cached team policy and raw signature. | `0600` | Written only after signature verification; read only after re-verification. |
| `audit-outbox-<name>.jsonl` | Sanitized events buffered for the collector. | `0600` | Written before shipping; drained after restart; at-least-once delivery. |
| `control-<hash>.json` | JSON `{version,name,pid,nonce,started_at,heartbeat}`. `<hash>` is the first 16 bytes of SHA-256(name), hex. | `0600` | Created by `startGuardControl`; heartbeat every 2 s; stale after 15 s; removed on exit. |
| `clear-taint-request-<hash>.json` | JSON `{version,nonce,guard_started,request_id,requested_at}`. | `0600` | Written by CLI; polled and removed by guard; TTL 2 min. |
| `clear-taint-result-<hash>-<request_id>.json` | JSON `{version,request_id,status,who,at,note}`. | `0600` | Written by guard; read and removed by CLI; stale results removed at next guard start. |
| `session-<hash>.taint` | JSON `{version,key_hash,origin_server,origin,ts,parent_pid?,parent_start?}`. `<hash>` is the first 32 hex characters (16 bytes) of SHA-256(session key). | `0600` | Shared session latch written on the first local latch; read and cached by `sessionTainted`; removed only by a human-approved clear or stale-file GC. |
| `session-<hash>.cleared` | JSON `{version,key_hash,request_id,ts}`. | `0600` | Clear marker written by `clearTaint`; polled by other Guards in the session. |
| `<config>.sylenix-backup-<UTC timestamp>` | Byte-for-byte copy of an MCP client config before `install`/`uninstall`. | Original file mode | `writeConfigBackup`. |

No tokens or auth headers are stored. The HTTP proxy keeps only the configured
upstream URL and an in-memory HTTP client; `Mcp-Session-Id` is passed through and
never written to disk. The audit log records tool names, argument key names,
paths/scope values and command paths, but not argument values or header values
(`event`).

## 11. What `make check` runs

`make check` is the aggregate target in the `Makefile`:

```text
check: fmt spdx-check vet core-test sdk-test selftest probe-test proxy-test \
       signing-test profile-test replay-test summary-test doctor-test \
       clear-taint-test stats-test team-test
```

It runs, in order:

1. **`fmt`**: fails if `gofmt -l cmd internal teams demo` reports any file.
2. **`spdx-check`**: fails if any `.go` or `.py` file under `cmd`, `internal`,
   `teams`, `demo`, `scripts`, `tests` or `sdk` lacks
   `SPDX-License-Identifier: Apache-2.0`.
3. **`vet`**: `CGO_ENABLED=0 go vet ./...`.
4. **`core-test`**: `CGO_ENABLED=0 go test ./cmd/sylenix-guard/...
   ./internal/... -count=1` for the CLI helpers, engine, policy, audit,
   approval, sidecar, observe/generate and path tests.
5. **`sdk-test`**: runs the Python SDK test and, when `node` is on PATH, the
   TypeScript SDK test.
6. **`selftest`**: builds both binaries, then runs `demo/selftest.py` and
   `demo/selftest.py --policy`.
7. **`probe-test`**: builds and runs the regression probes:
   `test_scratch_grant_bypass.py`, `test_protected_targets.py`,
   `test_policy.py`, `test_allowlist.py`, `test_install.py`,
   `test_version.py`, `test_redteam_2026_11.py`, `test_server_metadata.py`,
   `test_datamark_2026_11.py`, `test_profile_classes_2026_11.py`,
   `test_sidecar.py`, `test_observe.py`, `test_policy_generate.py`,
   `test_webhook.py`, `test_audit_verify.py`, `test_state_migration.py`,
   `test_archetypes.py`.
8. **`proxy-test`**: `test_http_proxy.py`, the stdio/HTTP parity, SSE, session,
   auth-header and pin-quarantine probes.
9. **`signing-test`**: `test_signing.py`, key generation, policy/pin signing,
   tamper detection and unsigned-file rejection.
10. **`profile-test`**: `test_profiles.py` for the built-in profiles.
11. **`replay-test`**: `scripts/replay_profile_session.py`, approval prompts per
    active hour for the recorded filesystem session.
12. **`summary-test`**: runs `scripts/summarize_audit.py` on
    `demo/fixtures/audit_sample.jsonl`, strips CRs and diffs against
    `demo/fixtures/audit_sample.expected.txt`.
13. **`doctor-test`**: `test_doctor.py`.
14. **`clear-taint-test`**: `test_clear_taint.py`.
15. **`stats-test`**: `test_stats.py`, including the `--name` traversal probes.
16. **`team-test`**: builds both binaries and runs
    `CGO_ENABLED=0 go test ./teams/... -count=1` for `teams/auditevent`,
    `teams/auditshipper` and `teams/policyserver`.

`team-test` sets `CGO_ENABLED=0` so the test binaries use Go's internal linker.
CI also runs `go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...` as a
separate gate before `make check`; that is a CI-only tool, not a module
dependency.

`make check` does not run the agent harness, sweep or `gif` target.
`make harness-scripted` uses `.venv/bin/python demo/harness.py --agent scripted
--runs 3`; that path is Unix-style and does not work as written on Windows.
`make gif` builds `bin/gifrunner` and runs `vhs demo/quickstart.tape`.

On Windows, `make check` needs a POSIX shell because `fmt` uses `test`, and
`summary-test` uses `tr` and `diff`.

## 12. What the protocol and probe suites check

`demo/selftest.py` is a dependency-free protocol test. It starts a fresh guard
per case in front of `demo/fake_server.py`, so each case begins with a clean
taint state. It runs twice under `make check`: flags mode and `--policy` mode.
The policy mode writes an equivalent state-dir policy with
`read_ticket: class: read` instead of passing `--readonly read_ticket`.

The cases cover: taint flow and datamarking, pin persistence and changed
definitions, invisible code points, non-JSON server output, malformed input,
large frames, interleaving, duplicate keys (the reply now echoes a clean
request id), unmatched responses, oversize frames, server-stream closure,
duplicate ids, damaged pin files, `structuredContent`, server-request taint,
scratch writes, grants and dialog fail-closed behavior.

`tests/probes/test_http_proxy.py` is the transport companion. It starts
`tests/probes/http_fake_server.py` and covers POST SSE responses, server
notifications on POST and GET SSE, session IDs, auth-header pass-through, token
non-persistence in state files and pin quarantine across a restart.

`tests/probes/test_signing.py` covers `keys init`, policy sign/verify, automatic
pin signing, one-byte policy and pin tamper detection, unsigned-file rejection,
`pins sign` recovery, public-key-only team mode, and refusal to put a private
key inside the state directory.

`tests/probes/test_redteam_2026_11.py` covers F1-F9 and now N1-N3:

- F1 shared session taint, clear, isolation, corrupt-file and restart cases.
- F2 tainted read-class sensitive reads, ordinary reads still forwarding, and a
  dialog-approvable non-hard credential read.
- F3 key/name differentials and `_meta` pass-through.
- F4 dialog rendering of destinations first; F5 instructions and metadata taint;
  F6 exact protected-file grants; F7 embedded-resource, marker and invisible
  range sanitisation; F8 profile class corrections; F9 scoped package path.
- N1 all listed credential-store shapes on a tainted read tool.
- N2 instructions first-sight pin, review-clear and change re-taint.
- N3 duplicate-key response id echo and null fallback.

`tests/probes/test_stats.py` covers the audit fixture, named-log resolution,
prompts per active hour, clear-taint events, usage errors and `--name`
validation (`..`, `../outside`, backslash traversal, subpaths and enough `..`
to escape).

The v0.2 probes drive the sidecar and new CLI paths:

- `test_sidecar.py`: plain allow/deny, `confidential`, ingest sanitisation,
  `(agent_id, session_id)` isolation, empty session 400, duplicate key 400,
  unknown field 400 and the 503 session bound.
- `test_observe.py`: live calls forwarded, `would_block`/`would_taint`, opaque
  `dir_bucket`, no raw path in the audit.
- `test_policy_generate.py`: deterministic draft, class mapping and
  `policy validate`.
- `test_webhook.py`: signed allow/deny, bad response HMAC, redirect rejection,
  fail-closed timeout path and host-only destination targets.
- `test_audit_verify.py`: restart `seq`/`prev_hash` continuity, tamper
  rejection and legacy-file handling.
- `test_state_migration.py`: fresh `~/.sylenix`, legacy fallback warning,
  both-present preference and explicit `--state-dir`.
- `test_archetypes.py`: all four templates load and enforce clean read,
  confidential `read_sensitive`, blocked high-impact and blocked egress.
- `sdk/python/test_sdk.py` and `sdk/ts/sdk_test.ts`: every non-`allow` decision
  raises `GuardDenied`; unavailable sidecars raise the unavailable error.

## 13. Findings, fixes and remaining risks

### 13.1 Resolved security findings

| ID | Status | Behavior now |
|---|---|---|
| F1 | Fixed | All Guards in one client session share `session-<hash>.taint`; a corrupt or unreadable latch taints; clear is human-only and propagated by a marker. |
| F2 | Fixed | A tainted read-class tool runs the sensitive/hard-credential scan; ordinary and non-credential protected reads still forward. |
| F3 | Fixed | Only exact lower-case `name`/`arguments` keys are evaluated; the forwarded call is rebuilt from those values; duplicate/fold-colliding keys are refused. |
| F4 | Fixed | The dialog renders destinations and protected targets before other arguments and categories. |
| F5 | Fixed | Non-empty initialize instructions pin/taint; first-sight definition metadata taints unless `trust_metadata`; completion values taint. |
| F6 | Fixed | A protected-target grant covers only the exact canonical files a human approved. |
| F7 | Fixed | Case-insensitive marker neutralisation, embedded-resource text handling and invisible-character stripping across result strings. |
| F8 | Fixed | Read-only profile classes no longer include download/write tools such as Jira attachment download or Playwright screenshots/snapshots. |
| F9 | Fixed | Profile matching keeps full scoped package paths under `node_modules`. |
| N1 | Fixed | The hard-credential path list above is enforced on tainted reads and sinks; no grant, scratch rule or dialog can cover it. |
| N2 | Fixed | Instructions are pinned as `instructions:initialize`; reviewed unchanged text does not taint, change or first sight does. |
| N3 | Fixed | `DUPLICATE_KEYS` echoes a clean top-level id; only a missing/unparseable/duplicated id becomes `null`. |
| #22 | Fixed | `stats --name` uses `validDoctorName`; separators, `.`/`..`, control characters and invisible characters are rejected. |
| #23 | Fixed | `event` counts local audit write failures and alerts at most once per minute; `savePins` returns write/rename failures, which callers alert and audit. |

The historical POC audit numbering (AUD-01 to AUD-10) is in
[`AUDIT_1.md`](AUDIT_1.md) and [`AUDIT_2.md`](AUDIT_2.md). This section uses the
red-team N1-N3 numbering plus the architecture #22/#23 numbering.

### 13.2 Remaining scope and enforcement risks

These are observations about the current tree, not changes.

1. **One MCP server per process, one HTTP endpoint per proxy.** There is no
   multi-server routing, OAuth broker, token refresh or credential store. Taint
   is shared only through the session-key latch, not through host built-in
   tools, attachments or pasted text. A restarted Guard with a new session key
   starts clean.
2. **The HTTP proxy does not enforce the server-command allowlist.** The
   allowlist is a launch control for a child process; `proxy` has no child
   command. A policy with `allowlist_enforced: true` therefore does not restrict
   `--upstream`.
3. **Auth-header pass-through is broad by design.** Every end-to-end request
   header except the explicit hop-by-hop/Host/Content-Length/Origin set is
   copied upstream. The guard does not validate or scope the credential; only
   the configured upstream sees it.
4. **The HTTP listener is loopback only by default, but `--listen` can expose
   it.** An explicit `0.0.0.0` or LAN address is accepted. The listener is plain
   HTTP; Origin and Host checking are not authentication.
5. **Session IDs are passed through, not mapped per client.** A client that
   presents another client's `Mcp-Session-Id` is forwarded with that ID; the
   upstream is responsible for authenticating the session.
6. **`--readonly` / `class: read` still skips egress and most sink checks.** The
   tainted-read path now checks sensitive and hard-credential targets, but a
   mis-listed read tool can still send data to a URL because the read branch
   does not run the egress decision. Listing a tool as read is a trust decision.
7. **`--trust` suppresses taint and datamarking for that tool's results.** It
   applies only to `tools/call`, not `resources/read` or `prompts/get`.
8. **Argument classification is a heuristic.** Only known path keys are treated
   as paths; a path under a content-named key is ignored, and an unknown-shaped
   value can be classified as ambiguous or not path-like. A tool-wide `--grant`
   can cover a call whose path the guard did not recognize.
9. **Pinning is trust on first use for definitions and instructions.** A first
   `tools/list` or `initialize` can contain prompt-injected text; the guard pins
   it and taints rather than rejecting it. A human must review it. Pin files are
   signed only when `--policy-key`/`--policy-pubkey` enable signing; otherwise
   they are same-user writable. Signing detects modification, not rollback.
10. **A later identical definition un-quarantines a tool.** A server that
    alternates between two definitions moves the tool in and out of quarantine;
    calls are blocked only during the quarantined period.
11. **A malformed `tools/list` result is skipped silently.** If the result shape
    is not the expected `{tools: [...]}`, no pins and no quarantine are recorded
    for that response.
12. **The guard does not reject duplicate keys in server frames.** Host frames
    get `hasDuplicateKeys` and `hasFoldCollidingKeys`; `fromServer` decodes with
    plain `json.Unmarshal`. A malicious server can present one value to the
    guard and another to a host that resolves duplicates differently. This is a
    server-trust residual, not the fixed N3 host-frame case.
13. **Datamarking is structural friction, not a content boundary.** Text items
    are wrapped, resource text is prefixed, markers are neutralised
    case-insensitively, and invisible characters are stripped. A host that
    ignores the wrapper, or a non-text schema the guard cannot rewrite, is still
    exposed to the content.
14. **Sensitive and egress checks are textual, not a sandbox.** Egress matching
    compares host strings and does not resolve DNS, follow redirects or pin IPs.
    Scratch path checks resolve symlinks but leave a check-to-write race.
15. **Dialog mode blocks the calling transport while a dialog is open.**
    `askHuman` runs synchronously; stdio stalls the session, HTTP stalls that
    request handler, and concurrent HTTP requests can each open a dialog. A slow
    dialog stalls the call for up to 60 seconds.
16. **Dialog text is truncated and sanitised.** Arguments are cut at 300
    characters and control/invisible characters are removed. Confusable or long
    arguments can still mislead a human.
17. **Existing state-dir and audit-file permissions are not tightened.**
    `MkdirAll(..., 0700)` and `OpenFile(..., 0600)` only set modes on creation.
18. **Clear-taint control files are same-user state, not authentication.** A
    same-user process, including the wrapped server, can request a dialog; only
    a human click clears the latch. Clearing does not revoke grants or
    quarantines.
19. **Two guards using the same `--name` and state dir share pins, audit and
    control paths.** Use a unique name per guard.
20. **`install` and `allow` persist and print server arguments.** A token passed
    in an argument can end up in `policy.yaml` and terminal scrollback. The
    audit log itself does not record argument values.
21. **The server's stderr is inherited, not mediated.** A server can write
    directly to the operator's terminal, including escape sequences or secrets.
22. **The pending-request map never expires.** A server that never answers an id
    leaves an entry for the life of the process.
23. **Signal cleanup is minimal.** The guard kills the child it started, not all
    descendants of a wrapper such as `npx`.
24. **Audit and pin writes are not fsynced and there is no rotation.** A power
    loss can lose the tail of the log or a recent pin. A full disk is now
    surfaced by #23 instead of being silent, but there is no queue or retry for
    the local audit file.
25. **Policy loading is one-shot; signing is optional.** The file is read at
    startup and not watched. Without `--policy-pubkey`/`--policy-key`, an
    unsigned policy is accepted. A policy with several `servers` entries must
    contain the active `--name`.
26. **`--policy`/flag precedence can surprise.** `--readonly` replaces policy
    and profile read classes, `--trust` replaces policy trust, and
    `--allow-write-under` replaces all policy `allow_paths`. A flag intended as
    an addition can silently remove profile defaults.
27. **Allowlist enforcement can be explicitly disabled with
    `allowlist_enforced: false` even when entries exist.**
28. **The signing private key is only as protected as the local account.**
    There is no HSM, OS keystore, remote signer or passphrase.
29. **Signing does not detect rollback.** An attacker with file access can
    restore an older signed policy/pin pair.
30. **Deleting a signature is a denial of service, not a bypass.** A missing or
    truncated signature stops startup with exit 2.
31. **The legacy stdio/HTTP decision path remains probe-tested.** The v0.2
    sidecar and shared helpers live in `internal/engine`, `internal/policy`,
    `internal/audit`, `internal/approval` and `internal/sidecar` with native Go
    tests. The older `cmd/sylenix-guard` decision code is still covered mainly by
    the Python probes; a future refactor can route it through the same engine.
32. **`make check` is POSIX-shell dependent on Windows.** `fmt` uses `test`,
    and `summary-test` uses `tr` and `diff`.
33. **Sidecar recovery depends on the local audit chain.** Before serving,
    replay verified events within the idle TTL into the bounded in-memory
    map (default 10,000, 24h). Merge restrictions by agent and session
    without refreshing timestamps. Earlier observe rows lacking latch flags
    restore both restrictions conservatively. Invalid history or overflow
    prevents startup. A full live map returns 503. Missing history cannot
    restore state. MCP latches remain separate.
34. **Windows sidecar sockets use AF_UNIX, not a separate named-pipe API.**
    `--socket` works on modern Windows through Go's Unix-socket support; older
    Windows builds should use loopback `--listen`.
35. **Observe `dir_bucket` is per-run.** The opaque mapping is not persisted;
    `policy generate` counts buckets within one audit file and never reconstructs
    the raw directory.
36. **Webhook approval is the only outbound path.** It is disabled unless
    `--approve webhook` and a secret are configured, follows no redirects,
    verifies the response HMAC and fails closed on any error.
37. **`local_stored_keys` is a narrow trusted-policy assertion, not a sandbox.**
    It accepts only exact reviewed recipient metadata key `"to"` on
    `write_scoped` tools with effective non-empty `allow_paths`. The exemption
    is limited to an exact top-level string under that key and only when the
    call is unambiguous and its paths resolve inside effective allow-path
    scope; every other destination/URL/path key and sensitive/protected/taint/
    confidentiality/approval check remains intact. Team overlays can only
    remove or narrow granted keys. Policy authors must not put
    `local_stored_keys` on delivery/upload tools; a misclassified or malicious
    tool implementation is outside Guard's enforcement boundary, like any
    wrongly classified read or write tool.
