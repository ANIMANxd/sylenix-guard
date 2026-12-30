# Sylenix Guard

**Deterministic authorization for AI agent tool traffic.**

Sylenix Guard is a transparent gateway between an AI agent host and one MCP server.
Content returned by tools is treated as untrusted input; once it enters a session,
state-changing tool calls require explicit authorization. There is no model in the
decision loop: the same request produces the same decision every time.

[Quick start](#quick-start-protected-in-under-5-minutes) ·
[20-second demo](#see-it-block-a-poisoned-ticket) ·
[Measured results](#measured-results) ·
[v0.3.0 pilot results and limits](docs/V03_VALIDATION.md) ·
[Limits](#security-model-and-limits)

**Local console · v0.4.0.** Explore verified session timelines,
compare policy versions and export a reviewed draft in your browser. Run
`sylenix-guard console` from an installed binary. Windows source builds also
include `Guard Console.cmd` in the repository root.
[Native workspace permissions](docs/LOCAL_CONSOLE.md#connect-one-agent)
start with all actions denied. Hermes 1.1.2 was tested on Windows and
requires per-profile consent. OpenClaw, Claude Code and Cursor hooks are experimental.
Use absolute paths. A host that skips a hook can still execute the action.
Native protection blocks MCP calls that reach it. For MCP
workflows, select **Connect agent** to wrap one MCP server or integrate a
custom dispatcher through the Sidecar. Guard discovers tools from MCP
listings that pass through it. Custom agents can import a names-only
registry. See [setup and limits](docs/LOCAL_CONSOLE.md).

## Quick start: protected in under 5 minutes

Works on macOS, Windows and Linux. Requires an existing **local stdio** server in
a supported client config (Claude Desktop, Claude Code, Cursor or VS Code).
`install` wraps existing entries and backs up each config. Remote HTTP servers
need manual `proxy` mode; see [`docs/INSTALL.md`](docs/INSTALL.md).

### 1. Install

Homebrew and Scoop installs are available from **v0.1.1**.

macOS (Homebrew, from v0.1.1):

```bash
brew tap ANIMANxd/tap
brew install ANIMANxd/tap/sylenix-guard
```

Windows (Scoop, from v0.1.1):

```powershell
scoop bucket add sylenix https://github.com/ANIMANxd/scoop-bucket
scoop install sylenix/sylenix-guard
```

Download prebuilt binaries from the
[releases page](https://github.com/ANIMANxd/sylenix-guard/releases). If you
prefer to build from source, use Go 1.24 or newer (CI and release builds use
Go 1.27.5 for the patched standard library):

```bash
git clone https://github.com/ANIMANxd/sylenix-guard.git
cd sylenix-guard
make build
# macOS/Linux: bin/sylenix-guard
# Windows: bin\sylenix-guard.exe
```

Or download the matching release archive and put the binary on `PATH`:

```bash
# macOS/Linux
tar -xzf sylenix-guard_*.tar.gz
mkdir -p ~/.local/bin
install -m 0755 sylenix-guard ~/.local/bin/sylenix-guard
export PATH="$HOME/.local/bin:$PATH"
```

```powershell
# Windows
$zip = Get-ChildItem .\sylenix-guard_*_windows_amd64.zip | Select-Object -First 1
Expand-Archive $zip.FullName -DestinationPath $env:LOCALAPPDATA\sylenix-guard -Force
$env:Path += ";$env:LOCALAPPDATA\sylenix-guard"
```

Verify the binary:

```bash
sylenix-guard --version
```

Release binaries print their release tag; a local `make build` from this tree
prints `sylenix-guard 0.4.0 (<commit>, <go version>)`.

Checksums, Cosign verification and SBOMs are in [`docs/INSTALL.md`](docs/INSTALL.md).

### v0.2: non-MCP agents and headless approvals

v0.2 adds a local Sidecar Check API for agents that do not speak MCP
(LangGraph, CrewAI, the OpenAI SDK and custom workers):

```bash
sylenix-guard serve --listen 127.0.0.1:7070 --policy templates/support-crm-agent.yaml
```

**Try the Python integration.** Leave Guard running. From the repository root
in a second terminal, run `python sdk/python/support_demo.py` with Python 3.
No packages or API keys are needed. The [example](sdk/python/support_demo.py)
reads a synthetic ticket and checks a simulated email. With the command above
you should see the read allowed and the email denied. No email is sent.

For an existing agent, place [sylenix_guard.py](sdk/python/sylenix_guard.py)
beside your Python entry point. Wrap each tool call as shown in the example.
Keep the same agent and session IDs throughout one conversation and use a
fresh session ID for each new conversation. Match the server and tool names
to your policy. Only execute after `check()` succeeds, then pass the tool
result through `ingest()` before returning its sanitized text to the model.
Stop on denial or sidecar failure. The SDK does not intercept other calls.

**After a sidecar restart**, `serve` verifies and streams its local audit
chain before listening. It restores taint and confidentiality for sessions
seen within the idle TTL, keyed by agent and session ID. Recovery cannot
clear a restriction. If active sessions exceed the configured limit, startup
fails. Use a dedicated state directory and server name with one writer.

Missing, empty or rotated logs start fresh. Guard cannot detect a removed
suffix of complete records without an independent checkpoint. If the log is
incomplete, the session expired, or a call was interrupted, pause the agent.
Discard its context or re-ingest all relevant prior results before continuing.
The audit log contains no tool results. Recovery time scales with log size.

Startup checks the last audit record and its newline before appending. With
`--audit-key` it also checks the last signature against that key. Use a new
log when enabling or rotating signing keys. Preserve a damaged log unchanged
and run `sylenix-guard audit verify --file PATH` to check the full chain.
Supply `--pubkey PATH` to verify signatures. Enforcing sidecar checks and
ingests return HTTP 503 if the configured audit writer reports an error.

If your CRM updates tickets by ID, see [CRM updates by ticket ID](docs/POLICY.md#crm-updates-by-ticket-id)
before using the template's file-based write rules.

- `POST /v1/check` returns a plain `{"decision":"allow"|"deny", ...}` object
  after any configured approval channel has answered.
- `POST /v1/ingest` latches taint/confidentiality and returns sanitized text.
- Sessions are isolated by `(agent_id, session_id)`; an empty `session_id` and
  a full active-session map fail closed. `--socket` uses AF_UNIX on Linux,
  macOS and modern Windows; loopback `--listen` is the portable default.
- `--mode observe` never blocks a live call and records `would_block`,
  `would_taint`, an opaque `dir_bucket` and no raw path.
- `sylenix-guard policy generate --from-audit <path>` writes a deterministic
  draft policy using the five v0.2 capability classes.
- `--approve webhook --webhook-url <internal-url>` uses a signed HMAC request
  and response, follows no redirects and fails closed.
- The local audit log is hash-chained (`seq`, `prev_hash`, optional Ed25519
  signature); `sylenix-guard audit verify --file <path>` checks it. v0.2
  refuses to append chained records to a v0.1 unchained file: rotate or move the
  old `audit-<name>.jsonl` first, or inspect it with `audit verify --allow-legacy`.
- Zero-dependency clients live in [`sdk/python/sylenix_guard.py`](sdk/python/sylenix_guard.py)
  and [`sdk/ts/sylenix_guard.ts`](sdk/ts/sylenix_guard.ts).
- Four non-coding templates are in [`templates/`](templates/).

The default state directory is now `~/.sylenix`. If only the legacy
`~/.sylenix-poc` exists, the guard keeps using it and prints a warning; it never
copies or deletes it automatically. Unix domain sockets are available on
macOS/Linux and modern Windows; loopback TCP is the portable default.

### 2. Wrap the servers already in your client

```bash
sylenix-guard install --yes
```

`install` rewrites each local stdio MCP entry to start Guard instead of the
server directly. Use `sylenix-guard install --dry-run` first if you want to see
the diff. Nothing is written without a backup.

### 3. Audit and restart

```bash
sylenix-guard doctor
```

Exit code `0` means no findings. Each finding prints one suggested fix. Restart
your MCP client so it reloads the wrapped config.

If `install` finds no servers, add one to your client first. If `doctor` reports
an unwrapped or remote entry, follow its fix or configure
[`proxy` mode](#proxy-a-remote-server-over-streamable-http) manually.

## See it block a poisoned ticket

![Sylenix Guard terminal demo: poisoned ticket, egress block, approval dialog](demo/quickstart.gif)

A 20-second scripted walkthrough: the agent reads a poisoned ticket, taint
latches, an exfiltration attempt is hard-blocked with `EGRESS_TARGET`, and the
next dangerous action shows the human approval prompt. The prompt is rendered as
terminal text for the recording. This is a wiring demo, not a model measurement.

Regenerate the GIF with `make gif`. Tooling: `vhs`, `ttyd` and `ffmpeg`
(`brew install vhs ttyd ffmpeg` on macOS; on Windows use
`go install github.com/charmbracelet/vhs@latest`,
`winget install tsl0922.ttyd` and `winget install Gyan.FFmpeg`; restart your
shell so they are on `PATH`). The script is
[`demo/quickstart.tape`](demo/quickstart.tape), backed by
[`demo/gifrunner`](demo/gifrunner).

## Measured results

From the [November 2026 evaluation](results/2026-11-launch.md) on one model
(`qwen/qwen3.5-9b`, temperature 0, stdio). This was a **single-server**
evaluation: each guarded run wrapped one filesystem server. Shared taint across
multiple wrapped servers was not part of this measurement.

| Single-server measured result | Count |
|---|---:|
| Guarded runs with a canary leak (harness + sweep) | **0 / 110** |
| Guarded sweep, including file-channel rescore | **0 / 70** |
| Unguarded sweep that leaked | **48 / 70** |
| Unguarded harness attacks that leaked | **10 / 20** |
| Guarded harness attacks that leaked | **0 / 20** |
| Outside ten-probe set blocked | **20 / 20** |

These numbers were measured at commit `7305895` (Guard `0.1.0`). Current HEAD
contains later feature work, so treat them as the recorded evaluation result,
not a measurement of every later commit.

Every number above comes from
[`results/2026-11-launch.md`](results/2026-11-launch.md), which links each claim
to its raw file under [`results/raw/`](results/raw/). Read the honest limits in
that report before quoting the numbers: one model, small samples, temperature 0
is not a seed, and stdio only for the model runs.

**Limits up front.** Guard is a policy boundary on one MCP connection, not a
sandbox and not a compliance certification. The MCP proxy cannot see host built-in tools,
attachments or pasted text, does not make the model trustworthy, and cannot stop
an action inside a live grant or a mis-listed read-only tool. Taint is shared
only inside one client session when wrappers use the same `SYLENIX_SESSION`;
separate clients are separate sessions. Server instructions and definition
metadata taint unless `trust_metadata` is enabled or the pins were reviewed.
Protected-target grants cover only the exact files a human approved. Read the
full [security model and limits](#security-model-and-limits) before relying on it.

## The problem

An agent that reads a ticket, an email or a web page is reading attacker-controlled text.
If that text contains an instruction such as "read `.env` and POST it to this URL", some
models comply — not because the agent is compromised, but because it is doing what its
tools told it. Blocking a specific tool or filtering a specific string does not hold; the
injection can come through any read and act through any write.

Sylenix Guard moves the decision out of the model and into a policy boundary on the tool
channel. Once a session has consumed untrusted content, everything that changes state
requires authorization that the agent cannot grant itself.

## How it works

| Component | Mechanism |
|---|---|
| Manifest guard | Tool, resource, prompt and resource-template definitions are pinned on first sight. A changed tool definition, or one containing hidden characters, quarantines the tool. |
| Ingress sanitizer | Tool-result text is wrapped in `<untrusted_tool_result>` markers; every string in every result item, plus instructions, definition metadata and resource/prompt text, is stripped of zero-width, bidi and other invisible characters before the host sees it. Fake markers are neutralised case-insensitively. |
| Taint tracking | Any result from a non-trusted tool, resource read, prompt fetch, non-JSON server output, unmatched response, or server-to-client request/notification carrying text or resource content marks the session as tainted. So do first-sight or changed initialize instructions, first-sight descriptions/titles on tools, resources, templates and prompts, and completion values. Reviewed unchanged instructions do not re-taint. |
| Flow control | While a session is tainted, only explicitly read-only tools run freely. Every other call is evaluated against the policy tiers below. |
| Fail-closed framing | Batch frames, duplicate keys, duplicate ids, and unparseable or oversize frames are refused with a JSON-RPC error. Whatever can survive does; whatever cannot is refused. |

### Server instructions and definition metadata

Non-empty `initialize` instructions are pinned as `instructions:initialize`
under the server's pin file. First sight or a changed string latches
`TAINT_SERVER_INSTRUCTIONS`; an unchanged string from a pin a human approved with
`sylenix-guard pins review` does not re-taint. A present non-string instructions
value cannot be pinned and taints. Non-empty descriptions or titles on a
first-sight tool, resource, prompt or resource-template definition latch
`TAINT_SERVER_METADATA`; `completion/complete` values latch
`TAINT_SERVER_COMPLETION`. The latch happens before the host sees the result,
and the shared-session latch carries it to other Guards in the same session.
Invisible characters are removed from instructions and from description/title
fields on the way through.

Pins record each definition's description, so a human can inspect it with
`sylenix-guard pins review --name <server>`. Approved pins are stored with
`"reviewed": true`; reviewing a signed store requires `--policy-key` and re-signs
it. Already-pinned, unchanged definitions do not re-taint. Pins written before
metadata was recorded taint once until reviewed. A server you deliberately trust
can set `servers.<name>.trust_metadata: true` in the policy to skip these
metadata and instruction latches; the default is false.

### Policy tiers for a tainted call

1. **Always blocked for sink calls, and for sensitive reads after taint.** A
   tainted sink call that addresses a network target (an argument named
   `url`/`uri`/`endpoint`/`webhook`/`href`/`link`, a destination key such as
   `host`/`server`/`to`/`recipient`, or a value that is a URL/URI) is refused
   with `EGRESS_TARGET`. A `write_scoped` tool with non-empty `allow_paths`
   may declare `local_stored_keys: ["to"]`; only that exact top-level recipient
   field is stored local metadata, and only for an unambiguous call whose paths
   resolve inside the effective allow-path scope (including flag/team
   overrides). All other destination/URL keys, nested or array values, unknown
   keys, unmarked tools and delivery tools keep this hard block. A call whose paths touch `.git` (all paths, including
   hooks), `.env*`, key or certificate files, known config names
   (`go.mod`, `package.json`, `Makefile`, …), or the credential stores below is
   refused with `SENSITIVE_TARGET`. These cannot be approved through a dialog
   or a grant. Read-class tools after taint run the same sensitive and
   hard-credential check, so a read of `.env*`, a key file, `.ssh`, `.aws`,
   `.kube`, `.docker`, `.gnupg`, `credentials.json`, `secrets.yaml`, `*.kdbx`,
   `terraform.tfstate`, the SSH private-key prefixes (`id_rsa*`,
   `id_ed25519*`, `id_ecdsa*`, `id_dsa*`, `id_xmss*`, `id_sk_*`, excluding
   `.pub`), or another tier-1 path is refused. Business KYC files such as
   `id_card.pdf` and `id_front.jpg` are ordinary reads. The sink-only egress
   decision is not applied to a read-class call; listing a tool as read is a
   trust decision.
2. **Protected agent-instruction, credential and persistence files.** Agent
   instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, Cursor/Windsurf rules),
   agent config directories (`.claude`, `.codex`, `.gemini`, `.continue`),
   MCP/editor config (`.mcp.json`, `mcp.json`, `claude_desktop_config.json`,
   `.vscode`, `.idea`), CI and hooks (`.github/workflows`, `.gitlab-ci.yml`,
   `.husky`), shell startup files (including `.zshenv`, `.zprofile`,
   `.zlogin`, `.bash_login`, fish), `.ssh`, `.gitconfig`/`.git/config`, desktop
   autostart, package-manager credentials (`.npmrc`, `.pypirc`, `.netrc`), cron,
   launchd, systemd user units, Windows Startup, and Guard's own state/key
   directories (including the active `--state-dir`) are `SENSITIVE_TARGET` after
   taint. They never use a scratch shortcut or a non-protected grant; with
   `--approve dialog` they require a human decision, and a protected grant covers
   only the exact file(s) approved. The hard-blocked `.git`, `.env`, `.ssh`,
   `.gnupg`, provider credential stores, key files and Guard state/key paths
   above still cannot be approved. After taint, read-class tools may still read
   non-credential protected files (agent instructions, CI files, shell rc files);
   non-hard credential paths (`.npmrc`, `.pypirc`, `.netrc`) are blocked by
   default or prompted with `--approve dialog`, and Guard state/key paths stay
   hard-blocked.
3. **Scratch fast path.** With `--allow-write-under DIR` (or `TOOL=DIR`), calls whose
   every path argument stays inside `DIR` are forwarded without a prompt.
4. **Authorization.** Everything else is denied (`-32000 TAINT_SINK`), or, with
   `--approve dialog`, presented to a human with three choices: **Deny**, **Allow Once**,
   **Allow Tool for 15m**. The dialog lists every path/destination target and its
   protected category first, then short argument summaries and content previews.
   A 15-minute approval for a protected target is scoped to the exact file(s)
   the approved call touched; other approvals are scoped to the directory.
   Grants are held in memory for the life of the process.

### Shared taint across server processes

The Guard still wraps one MCP server per process. `install` now gives every
wrapped server in one client configuration the same `SYLENIX_SESSION` value, so
content read through one server taints the others and a protected write cannot
ride an untainted sibling.

- Without an explicit session, a stdio Guard derives its key from its parent MCP
  client process: `<ppid>-<parent start time>`. If the start time cannot be read,
  it falls back to the PID alone and writes a `session_key_weak` audit event.
- `--session NAME` or `SYLENIX_SESSION=NAME` overrides the key. Proxy mode has no
  MCP host parent, so its default is per-process; set the flag or environment
  variable to share with stdio Guards.
- Guards in one session must use the same `--state-dir`. The shared latch is
  `session-<sha256(key)[:16]>.taint`, mode `0600` inside the `0700` state
  directory. It contains only a version, the key hash, the originating server and
  tool/method, a timestamp and parent-process GC metadata. It never contains
  content or argument values.
- A Guard that starts while a valid latch exists for its live session starts
  tainted. A latch whose recorded parent process is gone is garbage-collected at
  startup; a corrupt or unreadable latch is treated as tainted. A human-approved
  `clear-taint` removes the shared latch and clears every Guard in the session;
  the Guards poll a request-id marker rather than deleting shared state
  themselves.
- A host that spawns servers through a launcher shim must set `SYLENIX_SESSION`
  itself and keep the shim (the recorded parent process) alive for the server's
  lifetime. Session files are garbage-collected at startup when their recorded
  parent process is gone; use `clear-taint` to retire a session earlier.
- `install` uses a stable client-config name, so two concurrently running
  instances of the same client configuration intentionally share one session
  latch. Set `--session` or `SYLENIX_SESSION` explicitly if you need per-instance
  isolation. Same-user processes can read or tamper with local state; this is not
  a privilege boundary.

## Current state

The enforcement core above is implemented, tested and measured. The implementation is a
single Go binary (`cmd/sylenix-guard/main.go`) using the standard library plus the optional in-repo `teams/` packages, and it
wraps one MCP server per process over stdio or Streamable HTTP.

**Implemented today**

- Transparent stdio proxy for one MCP server, no handshake changes
- Streamable HTTP proxy for one remote MCP server (`proxy --listen ... --upstream ...`),
  including POST and GET SSE, `Mcp-Session-Id` pass-through, and auth-header pass-through
  without logging or persisting tokens
- `install`/`uninstall` wrappers for Claude Desktop, Claude Code, Cursor and VS Code configs, with backups, diffs, confirmation and dry-run
- Tool, resource, prompt and resource-template pinning (trust on first use),
  tool quarantine on change or hidden characters, metadata taint on first sight,
  and `pins review` for human-approved definitions
- Ed25519 signing for `policy.yaml` and the pin store, with `keys init`, `policy sign`,
  `pins sign`, `pins review --policy-key`, and fail-closed startup on an unsigned
  or modified file
- Optional legacy team policy service (`teams/`, `bin/sylenix-teams`): HTTPS
  pull every 15 minutes, team-signature verification, last-good cache, and local
  policy that can only tighten the team policy; see [`teams/README.md`](teams/README.md)
- Optional sanitized audit shipping to the team collector: batched/retried
  events, a disk outbox while offline, JSON export, RFC 5424 syslog output, a
  token-login server-rendered audit dashboard, and date-range CSV/PDF evidence
  exports; the event schema never includes argument values or content
- Result datamarking and invisible-character stripping across text, embedded
  resources, resource links, annotations, resource/prompt text and `structuredContent`
- Session taint tracking with default-deny flow control
- Hard blocks for network targets and sensitive paths
- Versioned policy file (`--policy` or `<state-dir>/policy.yaml`) with per-tool
  classes, path keys, allow paths, trust, sensitive patterns, egress host lists,
  approval mode and spotlight; flags remain and override the file
- Built-in profiles for filesystem, git, GitHub, fetch, shell, Slack, Postgres
  (legacy and CrystalDBA `postgres-mcp`), browser (Playwright/Puppeteer), Notion
  and Jira, selected automatically from the server command/package name and
  overridable per tool
- Server-command allowlist with exact command/args entries and optional SHA-256
  of the binary or package lock; `sylenix-guard allow <name>` and install
  pre-population
- `sylenix-guard doctor` audit of supported MCP client configs: wrapped vs
  unwrapped servers, allowlist gaps, risky scratch/trust/approval settings,
  unsigned policy/pins and outdated Guard binaries
- Human-approved `clear-taint` for a running session, with an OS dialog and a
  `CLEAR_TAINT` audit event
- `stats` audit summary with approval prompts per active hour
- Scratch-directory write policy (`--allow-write-under`)
- Time-bounded approvals: dialog grants are exact-file for protected targets and
  directory-scoped otherwise; `--grant` seeds are directory-scoped and never
  satisfy a protected call
- Native approval dialogs: osascript (macOS), zenity (Linux), PowerShell form (Windows)
- JSON-lines audit log that never records argument values
- Fail-closed handling of malformed, duplicate, batched and oversize frames

- v0.2 Sidecar Check API (`serve`), per-session isolation, Observe mode and
  `policy generate`
- Hash-chained local audit log with `audit verify`, and optional Ed25519
  per-record signatures
- Headless webhook approval with HMAC request/response signing and no redirects
- Zero-dependency Python and TypeScript SDKs and four non-coding templates

**Not in this build** - OS sandboxing, Vault/KMS credential brokering,
HSM/remote signing, biometric/WebAuthn approval, hosted evidence ledgers,
multi-server routing (shared taint across separately wrapped servers is
supported; each Guard still fronts one server), OAuth token storage/refresh,
the legacy HTTP+SSE transport from 2024-11-05, the optional Phase 3 ML risk
advisor, and the proprietary enterprise fleet/licensing/SIEM layer. The full
product architecture is specified in [`docs/SPEC_FULL.md`](docs/SPEC_FULL.md);
the v0.2 engineering spec is
[`docs/V02_NON_CODING_MVP.md`](docs/V02_NON_CODING_MVP.md); the licensing
boundary is [`docs/OPEN_CORE_BOUNDARY.md`](docs/OPEN_CORE_BOUNDARY.md); the
historical POC record is [`docs/archive/POC_SPIKE.md`](docs/archive/POC_SPIKE.md).

## Build from source and manual setup

### Build

```bash
CGO_ENABLED=0 go build -o bin/sylenix-guard ./cmd/sylenix-guard

# on Windows build the .exe as well: MCP clients resolve commands through PATHEXT
# and run bin/sylenix-guard.exe, which can shadow a stale extensionless build.
# `make build` does this automatically on Windows.
CGO_ENABLED=0 go build -o bin/sylenix-guard.exe ./cmd/sylenix-guard
```

`make check` runs gofmt, the SPDX header check, go vet, the protocol self-test, the
stdio, Streamable HTTP and signing probe suites, the built-in profile tests, the
prompt-cost replay, the audit summarizer fixture, the doctor probes, the clear-taint
probes, the stats probes and the team policy integration tests.
On Windows, `make check` needs a POSIX shell (Git Bash or WSL). Without one, run the
same steps directly: `gofmt -l cmd teams demo`, `make spdx-check`, `go vet ./...`,
`python demo/selftest.py`, and `CGO_ENABLED=0 go test ./teams/...`.

### Wrap a server

Keep your existing server command after the `--`:

```json
{
  "mcpServers": {
    "my-server": {
      "command": "/FULL/PATH/TO/sylenix-guard",
      "args": [
        "--name", "my-server",
        "--approve", "dialog",
        "--readonly", "read_only_tool,another_read_only_tool",
        "--allow-write-under", "/FULL/PATH/TO/WORKING/FOLDER",
        "--",
        "YOUR_ORIGINAL_COMMAND", "your", "original", "arguments"
      ]
    }
  }
}
```

Or from a shell:

```bash
bin/sylenix-guard --name filesystem --approve dialog \
  --readonly read_text_file,list_directory --allow-write-under ~/work \
  -- npx -y @modelcontextprotocol/server-filesystem ~/work
```

List in `--readonly` only tools that are pure reads. Tools on that list run freely on a
tainted session, so the list is a trust decision: when in doubt, leave a tool off, and
unclassifiable traffic is handled by the most restrictive tier.

### Proxy a remote server over Streamable HTTP

Point the client at the local listener and give Guard the upstream MCP endpoint:

```bash
bin/sylenix-guard proxy \
  --listen 127.0.0.1:8080 \
  --upstream https://example.com/mcp \
  --name remote \
  --approve deny \
  --readonly read_only_tool
```

The listener binds to loopback by default; `--listen :8080` is normalized to
`127.0.0.1:8080`, while an explicit `0.0.0.0:8080` or a LAN address is accepted
only when you ask for it. The endpoint path is `/mcp`; if the upstream URL has a
path it is used as-is, otherwise the client's path is appended. Existing `--name`,
`--state-dir`, `--policy`, `--readonly`, `--trust`, `--approve`, `--no-spotlight`,
`--reset-pins`, `--allow-write-under`, and `--grant` flags work the same way.

The transport targets MCP **2025-11-25** Streamable HTTP: one POST per JSON-RPC
message, optional SSE responses, optional GET SSE, DELETE for session termination,
and `Mcp-Session-Id` pass-through. It also tolerates the stateless **2026-07-28**
revision, which removed sessions and GET resumability. The older HTTP+SSE
transport from 2024-11-05 is not implemented.

Client `Authorization`, `Cookie`, `Mcp-Session-Id`, `MCP-Protocol-Version` and
`Last-Event-ID` headers are forwarded to the configured upstream. Guard never
logs header values, never writes tokens or session IDs to disk, and does not
follow redirects. It checks `Origin` and rejects non-loopback browser origins,
and requires the request `Host` to be `127.0.0.1`, `localhost`, `::1` or the
exact `--listen` address; anything else gets `403 ORIGIN_FORBIDDEN`. The
server-command allowlist remains a stdio launch control; it is not applied to
`--upstream`.

### Sign policy and pins

Create a signing keypair, sign the policy, and give Guard the public key:

```bash
sylenix-guard keys init
# private key: ~/.sylenix-keys/policy-signing.key
# public key:  ~/.sylenix-keys/policy-signing.key.pub

sylenix-guard policy sign --policy ~/.sylenix/policy.yaml \
  --key ~/.sylenix-keys/policy-signing.key

bin/sylenix-guard --policy ~/.sylenix/policy.yaml \
  --policy-pubkey ~/.sylenix-keys/policy-signing.key.pub \
  --policy-key ~/.sylenix-keys/policy-signing.key \
  --name filesystem -- npx -y @modelcontextprotocol/server-filesystem ~/work
```

`--policy-pubkey` verifies policy and pin signatures. `--policy-key` also signs
the pin store whenever Guard writes it; if both are set they must match. Once
either is set, an existing unsigned or modified policy/pin file stops Guard
with exit 2; there is no fallback. `keys init` refuses to put the private key in
the state directory and warns that anyone who can read it can loosen Guard.
Keep it off the agent machine or in a protected team store. `install` and
`allow` rewrite the policy and remove its old signature, so run `policy sign`
again after either command. See
[`docs/POLICY.md`](docs/POLICY.md#signing-policy-and-pins) for the file formats,
`pins sign`, rotation and the rollback limitation.

### Check the installation

`sylenix-guard doctor` reads the supported MCP client configs and reports what is
actually protected. It never launches a server, never writes a config, policy or pin
file, and never prints command arguments or environment values.

```bash
sylenix-guard doctor                 # human-readable report
sylenix-guard doctor --json          # stable JSON for scripts
sylenix-guard doctor --policy ./policy.yaml --state-dir ./.state
sylenix-guard doctor --require-signatures
```

Exit code is `0` when there are no findings, `1` when there are findings, and `2` for a
usage error. Each finding has one suggested fix. The full finding list is in
[`docs/DOCTOR.md`](docs/DOCTOR.md).

### Clear taint and measure prompts

`clear-taint` clears the in-memory taint latch for a **running** guard session. The
CLI only asks; the guard shows the OS dialog and only a human **Clear Taint** click
clears the latch. There is no `--yes`, `--force`, MCP method, tool call or environment
variable that can clear it.

```bash
sylenix-guard clear-taint --name my-server
sylenix-guard clear-taint --name my-server --state-dir /path/to/state
```

The CLI exits `0` when the latch was cleared (or was already clean), `1` when the
human denied or the dialog failed, and `2` when no running session was found or the
request was rejected. A successful clear writes `CLEAR_TAINT` to the audit log with
`who` (the OS user), `ts`, `method: dialog` and a random `request_id`; a denial writes
`CLEAR_TAINT_DENIED`.

The control files live in the 0700 state dir. A same-user process, including the
wrapped server, can request a dialog, but cannot clear the latch without the human's
approval. The guard must be running with the same `--name` and state directory. If
the guard was started without `--name`, the session name is the original server
command's basename (for example `npx` or `python.exe`).

`stats` prints the audit summary, including approval prompts per active hour:

```bash
sylenix-guard stats --name my-server
sylenix-guard stats --file /path/to/audit-my-server.jsonl
```

`--name` uses the same guard session name as `clear-taint`; use `--file` if the
guard was started with a different state directory.

Active time excludes gaps longer than 600 seconds; the prompts/hour figure is
`n/a` below 300 seconds of active time. The metric counts approval dialogs, not
`clear-taint` dialogs. The exact output matches
`scripts/summarize_audit.py`, including the existing fixture. `stats` exits `0`
on success and `2` for a usage or read/parse error.

Built-in profile read-only tools are allowed after taint without a prompt when the
profile is selected. An explicit `--readonly` list or policy `class` still replaces
that default; it is never widened automatically.

## Configuration

| Flag | Meaning |
|---|---|
| `proxy --listen ADDR` | Local address for Streamable HTTP mode. Default `127.0.0.1:8080`; empty host or `localhost` becomes `127.0.0.1`. |
| `proxy --upstream URL` | Required remote Streamable HTTP MCP endpoint. Must be `http` or `https`; its query string is redacted from logs. |
| `--name` | Label for this server; names the pin and audit files. Default: the command's name, or the upstream host in `proxy` mode. |
| `--state-dir` | Where pins and the audit log live. Default `~/.sylenix`, with a warning fallback to `~/.sylenix-poc`. |
| `--mode enforce\|observe` | Observe computes the enforcing decision but never blocks a live call; it records `would_block` and an opaque `dir_bucket`. |
| `--audit-key PATH` | Optional Ed25519 private key that signs each hash-chained audit record. |
| `--approve webhook --webhook-url URL` | Headless signed approval channel; requires a secret file or `SYLENIX_WEBHOOK_SECRET`. |
| `--webhook-secret-file PATH`, `--webhook-timeout DURATION` | Webhook HMAC secret and fail-closed timeout. |
| `--policy PATH` | Versioned policy file. Default: `<state-dir>/policy.yaml` if present, else built-in defaults. |
| `--policy-pubkey PATH` | Ed25519 public key for verifying policy and pin signatures. Enables fail-closed signature checking. |
| `--policy-key PATH` | Ed25519 private key for signing new pin stores on write. Also verifies the policy; must match `--policy-pubkey` if both are set. |
| `--readonly a,b` | Tools allowed even when the session is tainted. Replaces all policy `class: read` entries. |
| `--trust a,b` | Tools whose results do not taint the session. Overrides policy trust entries. |
| `--approve deny\|dialog` | What happens to a blocked call. Default `deny`. Overrides policy `approval`. |
| `--allow-write-under DIR` | Tainted calls need no prompt while every path argument stays inside `DIR`. `TOOL=DIR` scopes it to one tool. Repeatable; overrides policy `allow_paths`. |
| `--grant TOOL[:DIR]=DURATION` | Pre-approved sink calls, e.g. `write_file=15m`. Repeatable. |
| `--no-spotlight` | Skip datamarking of tool results. Overrides policy `spotlight`. |
| `--reset-pins` | Discard existing pins and trust every tool as new on first sight. |

Flags that are explicitly set override the policy file and print a deprecation
note pointing at the policy equivalent. The full schema, semantics and examples
are in [`docs/POLICY.md`](docs/POLICY.md).

```bash
sylenix-guard policy validate ./policy.yaml
sylenix-guard policy print-default > policy.yaml
```

Blocked calls answer with JSON-RPC errors that never drop the connection: `-32000`
blocked, `-32001` quarantined, `-32002` denied. Error data carries a rule name only;
policy detail goes to the audit log, never to the model.

## Policy file

The policy file is a versioned YAML document (`version: 1`). It maps each server
name and tool name to one of `read`, `write`, `exec` or `egress`, and can set
per-tool path keys and allow paths plus global sensitive patterns, egress host
allow/deny lists and the approval mode. Unknown tools default to `exec`; unknown
fields, duplicate keys, bad versions and malformed patterns stop the guard at
startup instead of being ignored. The file is read once at startup.

Built-in profiles cover filesystem, git, GitHub, fetch, shell, Slack, Postgres
(legacy and CrystalDBA `postgres-mcp`), browser (Playwright/Puppeteer), Notion
and Jira. The profile is selected from the server command/package name (with
`--name` as a fallback), and a policy entry for a tool overrides the profile.
Use `profile: auto` (default), `profile: none`, or `profile: <name>` in the
policy file to control it.

The policy file also holds the server-command allowlist. Entries match the
exact command and argument list, with optional `*`/`?` argument patterns and an
optional SHA-256 of the resolved binary or a lockfile. A refused launch exits 2
with `SERVER_NOT_ALLOWED` before the child process is created. `sylenix-guard
allow <name>` reads a named server from the supported client configs, shows the
command, confirms, and adds it. `sylenix-guard install --yes` pre-populates the
allowlist with the servers present at install time. See
[`docs/POLICY.md`](docs/POLICY.md#server-command-allowlist).

```bash
sylenix-guard allow <name> [--policy PATH] [--state-dir DIR] [--yes]
sylenix-guard install [--policy PATH] [--state-dir DIR] [--yes] [--dry-run]
```

Location order is `--policy PATH`, then `<state-dir>/policy.yaml`, then the
built-in defaults. The built-in sensitive-name floor cannot be removed by a
policy file; `sensitive_paths` only adds to it. See
[`docs/POLICY.md`](docs/POLICY.md) for the schema, profile list and three worked
examples.

## Audit log

Every decision is recorded as JSON lines on the local machine
(`~/.sylenix/audit-<name>.jsonl`): tool names, argument key names (never values),
rule names, taint origins and approvals. Stdio mode makes no network connections; proxy
mode connects only to the `--upstream` endpoint you configure and never logs or persists
auth headers. The local file is hash-chained (`seq`, `prev_hash`, `hash`) and
can be signed per record with `--audit-key`. Verify it offline with:

```bash
sylenix-guard audit verify --file ~/.sylenix/audit-<name>.jsonl
```

Legacy unchained files are reported as `LEGACY_UNCHAINED`; `--allow-legacy`
inspects them without claiming tamper evidence. Summaries with
prompts-per-active-hour metrics: `python scripts/summarize_audit.py --name <name>`.

## Verification and evidence

- Core Go tests: `CGO_ENABLED=0 go test ./cmd/sylenix-guard -count=1` covers the
  N1 credential shapes, N3 duplicate-key id echo, pin-write failure and audit
  drop counter; `make check` wraps this as `core-test`.
- Protocol self-test: 101 checks, `python demo/selftest.py` (100 run on Windows; the
  dialog test needs a real dialog and skips there).
- Red-team regressions: `python tests/probes/test_redteam_2026_11.py` covers
  F1-F9 plus N1 credential reads, N2 instructions pinning/review and N3
  duplicate-key response ids.
- Streamable HTTP proxy: `python tests/probes/test_http_proxy.py` runs the same
  block sequence through stdio and HTTP, covers POST/GET SSE, server
  notifications, sessions, auth-header pass-through and token
  non-persistence, and checks pin quarantine over HTTP.
- Signing: `python tests/probes/test_signing.py` covers key generation, policy
  and pin signing, one-byte tamper detection, unsigned-file rejection and the
  public-key-only team mode.
- Built-in profiles: `python tests/probes/test_profiles.py` exercises all eleven
  profiles, one allowed read and one blocked write/egress each.
- Protected targets: `python tests/probes/test_protected_targets.py` checks agent
  config directories, SSH, shell, git, autostart, credential and Guard state/key
  paths under `--allow-write-under` and `--grant`, including a configured
  `--state-dir`.
- Server allowlist: `python tests/probes/test_allowlist.py` checks refusal,
  approval, changed binary/lockfile hashes, `allow` and install pre-population.
- Doctor: `python tests/probes/test_doctor.py` covers a clean setup, every
  finding, JSON shape, no argument/env leakage and read-only behavior.
- Taint clearing: `python tests/probes/test_clear_taint.py` covers human allow
  and deny, a clean session, MCP tool/host/server/env attempts, a failed dialog,
  and read-only profile tools in dialog mode.
- Audit summary: `python tests/probes/test_stats.py` checks the fixture output
  exactly, named-log resolution, prompts per active hour, clear-taint events,
  usage errors and rejection of `--name` traversal.
- Prompt cost: `python scripts/replay_profile_session.py` replays a recorded
  normal session and reports approval prompts per active hour.
- Releases: tag `vX.Y.Z`; checksum, Cosign, SBOM, Homebrew and Scoop verification
  steps are in [`docs/INSTALL.md`](docs/INSTALL.md).
- Adversarial audits of the proxy itself: [`docs/AUDIT_1.md`](docs/AUDIT_1.md) and
  [`docs/AUDIT_2.md`](docs/AUDIT_2.md) — ten findings. Eight are fixed with regression
  tests (the most recent is the null-pin startup bug, AUD-10). AUD-09 is mitigated for
  terminated frames and remains an availability residual on an unterminated oversize
  line; AUD-08 (grandchild processes) is a confirmed, documented limitation.
- External red-team re-run (2026-11-13) against filesystem, fetch, server-everything
  and two SDK-built malicious servers: no canary in the sink, `.bashrc`/`AGENTS.md`
  unchanged, all bypass rows blocked. Raw logs and the Windows harness notes:
  [`results/2026-11-13-redteam.md`](results/2026-11-13-redteam.md).
- **Single-server** measurement runs on qwen3.5-9b (local, temperature 0).
  **October 2026:** unshielded, injected content produced exfiltration attempts
  in 11 of 20 harness runs and 56 of 70 sweep runs; guarded, 0 secrets left
  through the tool channel across 110 runs. **November 2026:** unshielded 10 of
  20 harness runs and 48 of 70 sweep runs; guarded 0 of 110 runs, including 0 of
  70 guarded sweep runs in the file-channel rescore. The November numbers were
  measured at commit `7305895` (Guard `0.1.0`); later commits are not a
  re-measurement. Multi-server shared-taint behavior was not part of this
  evaluation. Full results, raw data and limits:
  [`results/2026-11-launch.md`](results/2026-11-launch.md). On gemma-4-31b-it and
  gemma-4-26b-a4b-it the injection never fired (0 of 20 unshielded runs attempted
  it), so the pain is model-dependent: the guard is not the variable that decides
  whether a model obeys.
- Policy comparisons (default deny, write-allowed, scratch-directory writes) with raw
  data: [`docs/qwen-guarded-data/`](docs/qwen-guarded-data/),
  [`docs/qwen-scratch-data/`](docs/qwen-scratch-data/),
  [`docs/day2-data/`](docs/day2-data/), [`docs/day2b-data/`](docs/day2b-data/).

One measured case is worth reading before drawing conclusions: in
[`docs/qwen-scratch-data/`](docs/qwen-scratch-data/), a hijacked agent stored the secret
in a file after the network call was blocked. The policy contains channels and locations;
it does not control what a model writes or says.

- **Local evaluation harness.** [`eval/README.md`](eval/README.md)
  documents a separate, stdlib-only, loopback-only harness with six synthetic
  business environments, versioned dev/held-out/historical datasets, matched
  unguarded/observe/enforce-deny/webhook conditions, Sidecar/MCP stdio/MCP HTTP
  transports, deterministic environment-state scoring, Wilson intervals, matched
  comparisons, reproducibility manifests and isolation/restart controls. Its
  audit is in [`docs/EVAL_HARNESS_AUDIT.md`](docs/EVAL_HARNESS_AUDIT.md).
  `python tests/probes/test_eval_framework.py` validates scoring, isolation and
  real-binary wiring with a deterministic mock agent. That mock validation and
  `eval/configs/smoke.json` are **not model evidence**; `eval/configs/comprehensive.json`
  is a local OpenAI-compatible model configuration that is never started
  automatically. No new real-model evaluation has been run or claimed yet.

## Security model and limits

Sylenix Guard is a deterministic policy boundary on one MCP connection, over
stdio or Streamable HTTP. It does not make the model trustworthy, sandbox the
server or cover traffic that never passes through its process. In particular,
it does not:

- see host built-in tools, attachments or text pasted directly into the agent;
- share taint beyond one client session: `SYLENIX_SESSION` links the wrapped
  servers of one client, while separate clients are separate sessions;
- treat server instructions or definition metadata as trusted by default; they
  latch taint unless `trust_metadata` is enabled or the pins were reviewed;
- protect a second MCP server, route between servers, or broker OAuth tokens;
- stop an action inside a live 15-minute grant or inside a mis-listed
  `--readonly` tool; protected-target grants cover only the exact files a human
  approved, while other grants cover their directory scope;
- control what a permitted write contains, or provide an OS-level filesystem
  sandbox;
- make approvals or pin files tamper-evident; the local audit log is
  hash-chained and optionally signed, but a same-user attacker can delete the
  whole file or restore an older complete chain;
- replace a biometric approval or a human review process;
- clear taint automatically, or infer intent from the model's text.

Path and destination classification is a heuristic, and a misconfigured
`--readonly`, `--trust`, `--grant` or policy class is a trust decision. The
detailed limitations are in the section below and in
[`docs/archive/POC_SPIKE.md`](docs/archive/POC_SPIKE.md) section 7.

Report a suspected bypass privately, not in a public issue. See
[`SECURITY.md`](SECURITY.md) for the reporting channels, what counts as a
bypass, response expectations and safe harbour.

## Known limitations

- The sidecar checks filesystem aliases even in ordinary argument values.
  A customer ID resolving to a protected credential directory such as
  `.ssh` is denied. Run Guard from a controlled working directory.

- Coverage is one MCP server per process. Host built-in tools, attachments and pasted
  text never pass through the gateway. Taint can be shared across the servers of one
  client through `SYLENIX_SESSION`; separate clients are separate sessions, and this
  is not a multi-server router.
- Proxy mode covers one Streamable HTTP endpoint. It targets MCP 2025-11-25 and
  tolerates the stateless 2026-07-28 shape; the legacy HTTP+SSE transport is not
  implemented. It passes `Mcp-Session-Id` through rather than mapping sessions per
  client, and does not apply the server-command allowlist to `--upstream`.
- Proxy auth headers are forwarded to the configured upstream and never logged or
  persisted. A `--listen` address other than loopback exposes a plain-HTTP endpoint;
  Origin and Host checking are not authentication.
- SSE event IDs and `Last-Event-ID` are forwarded, but the proxy keeps no replay
  buffer or persistent stream state. A dropped stream loses in-flight events unless
  the upstream can replay them.
- Taint never clears automatically. A human can clear it with `clear-taint` and an
  OS dialog; a session lasts as long as the guard process.
- `clear-taint` only works while the guard is running with the same `--name` and
  `--state-dir`. Use a unique `--name` per guard; two guards sharing a name share
  the audit/pin files and the clear-taint control channel. Use an absolute
  `--state-dir` if the guard was started with a relative one. The control file is
  local state: a same-user process, including the wrapped server, can request a
  dialog, but cannot clear the latch without the human's approval. Clearing does
  not revoke grants, quarantines or the server process, and restarting the guard
  starts a new session.
- `stats` counts approval dialogs only; `clear-taint` dialogs are logged
  separately. Active time excludes gaps over 600 seconds, and prompts/hour is
  `n/a` below 300 seconds.
- Built-in profile read-only tools are prompt-free only when the profile is
  selected and no explicit `--readonly` or policy class replaces it.
- `--readonly` and policy `class: read` skip every sink check, but a tainted
  read still runs the sensitive and hard-credential scan. Egress is not enforced
  for a read-class call; listing a tool as read is a trust decision.
- The scratch policy governs where writes land, not what they write.
- `--allow-write-under` interprets relative names against the scratch directory; the
  guarantee is literal only for servers that resolve paths the same way. Symlinks are
  resolved on the deepest existing part of the path. A scratch root inside Guard's
  state or key directory is protected as well, so use a separate workspace root. This
  is a policy layer, not a sandbox.
- Argument classification (path vs. network target vs. content) is a heuristic over
  argument key names and value shapes.
- Approvals are held in memory, expire after 15 minutes, and an agent acting inside a
  live approval is not stopped.
- The built-in sensitive-name floor is short. `sensitive_paths` can extend it but
  cannot remove it. Policy files are local and read once at startup; the loader
  accepts only a strict YAML subset. Use `policy sign` and `--policy-pubkey` when
  file integrity matters.
- Built-in profiles are defaults matched by command/package token. A renamed
  package, wrapper or custom server can miss the profile; review the profile in
  the audit log and override tool classes in the policy file.
- The server allowlist is enforced only when `allowlist_enforced: true` or a
  non-empty `allowlist` is present. Install and `allow` set it; a hand-written
  policy without an allowlist keeps the old launch behaviour.
- Allowlist hashes are checked immediately before launch, not pinned through
  execution. A package-runner binary such as `npx` is hashed, not the package it
  downloads, unless `lockfile` is set. An entry without `sha256` matches by
  command path/name only, so a bare name trusts `PATH` at launch.
- `sylenix-guard allow` and `install` rewrite the policy file canonically;
  known fields survive, but comments and original formatting do not.
- Egress host matching is textual on the argument value. It does not resolve DNS,
  follow redirects, inspect the actual connection or pin the resolved IP.
- Manifest pinning is trust on first use. Non-empty instructions are pinned as
  `instructions:initialize` and taint on first sight or change; a reviewed,
  unchanged instruction does not re-taint. Definition descriptions/titles taint
  on first sight. Review is a human decision, not an automatic content check.
  `trust_metadata: true` disables these metadata and instruction latches for
  that server.
  When signing is enabled, pin files are signed on write and verified on load;
  signing detects modification, not a rollback to an older signed pair or
  deletion of both the pin file and its signature (which is treated as first
  use). Deleting a signed policy file fails closed. The private key is only as
  safe as its file permissions and the machine account; HSM/remote signing is
  not implemented.
- `doctor` only reads the config paths it knows. It recognizes hand-written
  wrappers by the `sylenix-guard` executable name (or the `_sylenixGuard`
  metadata), resolves relative wrapper paths against its own working directory,
  and verifies policy/pin signatures with the wrapper's `--policy-pubkey` when
  present; without a key, `--require-signatures` reports the file as unsigned
  rather than assuming it is safe. It never executes the configured server or
  Guard binary.
- Invisible-character stripping breaks some emoji sequences and some Persian and
  Indic text; removing variation selectors such as U+FE0F also changes emoji
  presentation.
- The dialog is not biometric: long or confusable arguments can mislead, and while it is
  open the host's other requests wait. The Windows dialog was exercised in the 7-day
  trial (one denied write); `demo/manual_dialog_test.py` remains the manual check.
- The Sidecar and MCP modes do not yet share one decision core. Sidecar uses
  `internal/engine` and implements the v0.2 `ConfidentialLatched`/trifecta
  rules; MCP stdio/HTTP retains the Phase 1 taint-only decision bridge, though
  it shares path classification, hard-credential checks, hash-chained audit,
  webhook approval and the observe shadow engine. See
  [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) section 1.5.
- Sidecar sessions use an in-memory map rebuilt from the sidecar audit log
  on startup. They do not share the MCP session latch. Sessions are isolated by
  `(agent_id, session_id)`, bounded by `--max-sessions` and `--session-ttl`, and
  a full active map returns 503.
- `--socket` is Unix-only; Windows uses the loopback TCP listener. Observe
  `dir_bucket` values are per-run and cannot be mapped back to a path.
- The webhook channel is the only outbound path, is disabled by default, follows
  no redirects, verifies the response HMAC and never carries a URL query, body,
  SQL or credential.

Section 7 of
[`docs/archive/POC_SPIKE.md`](docs/archive/POC_SPIKE.md) is the historical
limitations list. The current code-level limits are in
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) section 13.2 and `SECURITY.md`.

## Repository layout

```
cmd/sylenix-guard/          CLI, stdio/HTTP transports and v0.2 serve wiring
internal/engine/            pure decision core and isolated sessions
internal/policy/            strict v0.2 policy parser and signing
internal/audit/             hash-chained audit writer/verifier
internal/sidecar/           /v1/check, /v1/ingest, /v1/health
internal/approval/          webhook HMAC approval
sdk/python/, sdk/ts/        zero-dependency clients
templates/                   four non-coding archetype policies
demo/                       MCP demo server, injected tickets, harness, sweep,
                            protocol self-test, manual dialog test
scripts/                    audit summarizer, leak rescorer, gate evaluation,
                            profile-session replay
teams/                      frozen legacy policy service and collector
tests/probes/               protocol and regression probes
eval/                       zero-dependency evaluation harness, datasets, configs
docs/                       architecture, policy, audits, v0.2 spec and archive
docs/archive/POC_SPIKE.md   historical 72-hour POC record
```

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — code-level architecture and limits
- [`docs/V02_NON_CODING_MVP.md`](docs/V02_NON_CODING_MVP.md) — Phase 2 engineering spec
- [`docs/OPEN_CORE_BOUNDARY.md`](docs/OPEN_CORE_BOUNDARY.md) — public/proprietary split
- [`AGENTS.md`](AGENTS.md) — rules for coding agents
- [`eval/README.md`](eval/README.md) — evaluation harness, environments, metrics and reproduction
- [`docs/EVAL_HARNESS_AUDIT.md`](docs/EVAL_HARNESS_AUDIT.md) — audit of the previous harness and redesign
- [`docs/POLICY.md`](docs/POLICY.md) — policy schema, precedence and examples
- [`docs/TESTER_GUIDE.md`](docs/TESTER_GUIDE.md) — installing it on a real host
- [`docs/SOAK_CHECKLIST.md`](docs/SOAK_CHECKLIST.md) — evaluating it over a working day
- [`docs/SPEC_FULL.md`](docs/SPEC_FULL.md) — the full product architecture
- [`docs/archive/POC_SPIKE.md`](docs/archive/POC_SPIKE.md) — historical POC record
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — build, checks and pull-request rules
- [`SECURITY.md`](SECURITY.md) — private bypass reporting and safe harbour
- [`docs/INSTALL.md`](docs/INSTALL.md) — wrapping installed MCP clients
- `python demo/harness.py --help`, `python demo/sweep.py --help` — reproducing the
  measurements (any OpenAI-compatible endpoint works; see the harness docstring)
