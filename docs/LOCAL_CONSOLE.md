# Local console

Run `sylenix-guard console` with v0.4.0. A private loopback link opens in
the default browser. Keep the link private. Windows users building from
source can also run `make build` and double-click **Guard Console.cmd**.
Claude Code and Cursor native hooks are experimental. See the
[release validation and migration notes](V04_RELEASE.md).

Use **Ctrl+K** to search pages and audit records. On desktop the sidebar
toggle keeps a compact icon rail. The preference lasts for this tab.
On narrow screens the same control opens the navigation drawer.

## Connect one agent

### OpenClaw (experimental)

Use the red claw in **Connect agent** on the machine running the gateway.
Only the default ~/.openclaw profile is supported.

- **MCP** reads strict JSON from ~/.openclaw/openclaw.json under
  mcp.servers. Stop the gateway before connecting a supported local stdio
  entry. Restart it and check a harmless tool call. JSON5, includes,
  custom config paths and remote servers require manual setup. Only
  calls to the selected server are covered.
- **Native** selects **Prepare plugin**. Review the generated files in
  ~/.openclaw/sylenix-guard-plugin. In PowerShell or a POSIX shell run
  the following commands and review OpenClaw's trust prompts.

      openclaw plugins install --link "$HOME/.openclaw/sylenix-guard-plugin"
      openclaw plugins enable sylenix-guard

Restart the gateway and verify registration with the host. This is a
gateway-wide before_tool_call hook. Save workspace permissions, then
verify a harmless absolute read and a denied command in the host and
console. The plugin requests a block on missing or invalid Guard output.
Skipped hooks, competing argument rewrites and alternate runtimes are
outside coverage. Do not assume a prepared plugin is running. Uninstall
the link in OpenClaw and stop the gateway before disconnecting in Guard.
Modified plugin directories need manual review.

[OpenClaw plugin management](https://docs.openclaw.ai/plugins/manage-plugins)
and [tool policy hooks](https://docs.openclaw.ai/plugins/hooks/tool-policy).

### Hermes, Claude Code and Cursor

For Hermes, choose **Default** or a named agent before connecting. Guard discovers local `profiles/<name>/config.yaml` entries with supported names. Both setup options apply to the selected profile. Use **Scan again** after creating an agent.

#### Native tools • workspace permissions

Close the app, choose its logo in **Connect agent** and click **Connect
native tools**. This changes the user profile across projects. Reopen the
app and accept its hook consent prompt if shown. For Hermes the prompt is
shown only by a foreground terminal chat: run `hermes -p <name>` (or
`hermes` for Default), check that the event is `pre_tool_call` and the
command is the Guard hook, and answer `y`. Without that approval Hermes
skips the hook in non-interactive sessions and runs the tool without
protection. The console shows **Approval required**, offers the exact
command, and refreshes after approval. Guard never approves the hook for
you and never enables Hermes's global auto-accept switches.

Enter a trusted absolute project folder in **Authorized workspace**. Enable
document reads and save. Ask the agent to read an existing README.md
using its absolute path. Inspect the recorded decision and check that the
host followed it. The console distinguishes **Agent detected · Not
connected**, **Approval required**, **Configured · Waiting for first tool
call**, **Guard decision recorded · Enforcement unverified**, **Integration
error**, **Agent not detected** and **Disconnected**. A recorded decision
means Guard answered a verified hook request; neither it nor the configured
state proves that the host enforced the response or will invoke future hooks.

| Client | User setting | Hook behavior |
| --- | --- | --- |
| [Hermes](https://hermesagent.com/docs/user-guide/features/hooks) | Same config as below | `pre_tool_call` with `fail_closed`. Requires per-profile consent. Safe mode skips hooks. Existing YAML hooks require manual review. |
| [Claude Code](https://code.claude.com/docs/en/hooks) | `~/.claude/settings.json` or absolute `CLAUDE_CONFIG_DIR` | `PreToolUse` returns a structured denial or leaves host permissions unchanged. Failures or timeouts can let actions proceed. |
| [Cursor](https://cursor.com/docs/agent/hooks) | `~/.cursor/hooks.json`, version 1 | `preToolUse` with `failClosed`. Requires compatible host support. |

**Default deny, including upgrades.** Native hooks read a per-installation
permissions file from the local state directory on each call. Missing or
invalid settings grant nothing. **Block all** clears grants and reports
**All tools blocked by policy**. Disconnect revokes access. Saving replaces
permissions for the entire selected profile and applies on the next call
without restarting the agent. A failed save keeps the previously saved
permissions and reports the specific problem (for example a missing folder
or the required existing GuardNotes subfolder). Keep settings and the
executable in trusted local directories. Windows folder paths are matched
case-insensitively.

Document reads (.md, .txt, .rst), supported source reads and new notes
are independent. Notes require an existing GuardNotes subfolder and a new
simple .txt filename directly inside it. Only write_file or Write with
a path and content is eligible. Never enable notes in a synced, watched or
untrusted directory. The hook checks before dispatch and cannot guarantee
exclusive creation against concurrent changes. No file content inspection,
MCP taint sharing, general edits, network tools or shell grants are provided.

Hermes 1.1.2 reported the gateway directory instead of the session workspace.
Guard now requires absolute file paths under the operator-selected folder
and ignores host cwd for authorization. See [release validation](V04_RELEASE.md).

Guard runs a short-lived local subprocess for each request. It checks a
bounded JSON payload (1 MiB) and appends a decision to a separate local
hash-chained audit per installation. Malformed input and audit write failures
produce denial responses. No command strings, paths, tool output or raw
session identifiers are written to this audit. An interrupted process can
leave an audit lock. Check for active hooks before removing a stale lock.
The console need not remain open. Keep the executable at the installed path.

Close the app and click **Disconnect** to remove the matching entry. The
adjacent `.guard-native.bak` stores rollback metadata, not a copy of the
profile. The installer preserves unrelated settings, including CRLF line
endings and a leading UTF-8 BOM, and declines ambiguous edits. A reformatted
or modified hook may require manual review. Hermes keeps its own consent
allowlist entry after disconnect; reconnecting installs a new command that
requires fresh approval. Do not edit settings concurrently. Use only trusted
local profiles, project folders, other hooks and executables. The host
controls the working directory, hook ordering, argument rewrites and final
dispatch. A path can change after a check. Remote filesystems, alternate
profiles, pasted context, attachments, actions outside the hook and hosts
that skip hooks are outside this guarantee. No OS sandbox or whole-agent
enforcement is provided.

#### MCP servers

In **Connect agent**, choose your app. Guard looks for existing local MCP
servers in that user's settings on the machine running the console.

| Client | Default location | Section |
| --- | --- | --- |
| Hermes | `~/.hermes/config.yaml`, the Windows profile under `AppData/Local/hermes` when present, or `config.yaml` under an absolute `HERMES_HOME` | `mcp_servers` |
| Claude Code | `~/.claude.json` | top-level `mcpServers` |
| Cursor | `~/.cursor/mcp.json` | top-level `mcpServers` |

1. Select an existing, trusted local command. The preview exposes server
   names and availability. It omits arguments, environment and client state.
2. Close the client and click **Connect** beside a trusted server. The
   console accepts a single-use reference from the latest scan for that
   app, valid for five minutes. It checks the preview fingerprint, saves
   the original entry beside the file and replaces only the selected entry.
   It uses the current Guard executable, the original server name and deny
   approvals. Keep that executable in place. Protect the adjacent
   `.guard-*.bak` file like the original settings, including any secrets.
3. Restart the app, refresh tools and request a harmless read. Check the
   new decision, time and tool. The runtime check is local to that server
   name. Use distinct names across clients to avoid mixed audit histories.
4. To undo, close the app, click **Disconnect** and confirm the restore.
   Reopen the app. If the preview expired, rescan.
   A modified wrapper or missing backup needs manual review.

Use regular UTF-8 files up to 4 MiB in trusted local directories. Avoid
concurrent edits. Hermes supports simple block mappings with command and
text arguments. JSON must be strict, without comments. Profiles, project
settings, built-in agent tools and routes outside this MCP server remain
outside coverage. If the list is empty, configure an MCP server in your
client first. Use **Manual setup** for remote URLs and custom integrations.

### Manual setup

Select **Connect agent** in the Getting started panel or the sidebar. Choose what you have on hand. The connection is the route between an agent and
its tools. The console generates the configuration and follows Guard's audit.
It cannot intercept other routes. Use a distinct server name for each
integration and remove any direct route around Guard.

| Transport | Where to connect | What Guard can discover |
| --- | --- | --- |
| MCP stdio | Choose **Tool settings**. Paste one trusted entry or select a JSON file with `mcpServers` or `servers`. In your client, replace that entry with the generated wrapper and restart. Preserve unrelated entries and private environment settings. | Names on each `tools/list` page the client actually requests. |
| MCP Streamable HTTP | Choose **A server link** or paste a plain URL into **Tool settings**. Enter the upstream endpoint, start the generated proxy command on the agent machine and point the MCP client at the displayed loopback URL. | Same listing behavior as stdio. Refresh the client’s tools to trigger discovery. |
| Sidecar | Choose **My agent’s code**. Generate settings from tool names, import an existing policy or export a reviewed draft. Start the generated command from its directory. Wrap the agent’s single tool dispatcher using the Python or TypeScript snippet. | Tool names recorded at decision time, plus optional explicitly imported registry names. |

### Using tool settings

Use trusted input only. The console reads the configuration locally in the
tab, up to 256 KiB for files. Leave credentials out of the configuration
and command arguments. A file can contain up to 256 server entries. Select
one. For multiple local servers, copy the replacement object over the value
of the selected server key only. For a single server, you can also use
**Copy just this server entry**. The console never writes to your app.
For HTTP, run the generated command and use **Copy local URL** to change
the address in your app. Hosts requiring custom authentication, headers or
additional unsupported fields need manual setup.

**Copy & watch** copies a configuration or launch command and selects the
default local audit by name. It does not execute commands, change client
settings or prove a connection. **Watch audit** works independently for
existing installations. The local name must start with a letter or digit
and contain up to 64 ASCII letters, digits, underscores or hyphens. Use
the exact existing policy server name. The selected name persists in this
tab. With a custom state directory use `console --audit FILE`. This mode
stays bound to the launch file.

Check that Guard starts successfully. Port suggestions come from a temporary
loopback bind and are not reservations. Preserve required signing, policy
and approval flags from your installation. Use only trusted server commands.
Keep secrets out of arguments and URLs. The HTTP helper supports plain
paths over HTTPS or local loopback HTTP. It never fetches the upstream.

Refresh tools, then request a harmless test read in your agent. Verify the
new decision, tool and timestamp under **Decisions**. A historical audit
can be displayed while the agent is offline. A new event alone may be
startup or discovery. Check the actual decision before relying on the route.

### Start from Python or TypeScript without a policy file

1. Choose **My agent’s code**, name the agent and choose your project
   language. Enter one exact tool name per line or import from code.
2. Choose **Review tools**. Describe each tool explicitly. The guided form
   supports 1–64 names and maps ordinary reads to `read_untrusted`, private
   reads to `read_sensitive` and actions to `write_high_impact`. Actions can
   run in a clean session. Approval requests default to deny. For scoped
   writes, destination rules or custom approvals, use the policy editor.
3. **Download reviewed settings** validates the file and prepares a launch
   command pinned to its bytes. Run it from the download directory.
4. Download the standalone client from this page, place it alongside your
   project code and adapt the dispatcher example. Route every tool through
   the check and ingest calls. Keep the session ID stable per conversation.
5. Use **Watch audit** before asking the agent to read an item. Choose
   **Inspect new decision** and check the tool and time. Reopening setup
   starts a new observation window. A matching policy alone does not prove
   that the agent used Guard.

### Start a Sidecar from a reviewed policy

1. Review the version in **Policy history**, select **Export reviewed policy**
   and then **Continue to Connect agent**. The command uses the versioned
   download name. **Export JSON** from the editor also prepares a launch,
   labeled as an editor export. For an existing local file use **Choose
   policy file** in the Sidecar setup. Choose the intended server if the
   file defines more than one.
2. Use **Check file or renamed download** if your browser changed the
   filename. Only byte-identical copies of the selected export pass.
   Selecting a different file disables the command until a match is found
   or you explicitly choose **Change policy**. Use simple filenames with
   letters, digits, spaces, underscores, parentheses, dots and hyphens.
3. A deny policy uses deny. For a webhook policy, choose **Signed webhook**
   or **Deny-only test**. The latter explicitly overrides the file and
   produces no reviewer request. For signed review set SYLENIX_WEBHOOK_URL
   to the trusted internal endpoint and SYLENIX_WEBHOOK_SECRET_FILE to the
   local secret file path in the launching shell. The generated command
   references the variables. Keep values outside the browser. Dialog is
   available only for MCP.
4. Select **Simulate launch** to check this file, server and effective
   approval mode. Run the generated command in the folder containing the
   file. The optional serve flag `--policy-sha256` requires an exact 64-digit
   hexadecimal SHA-256 digest. Guard checks the same bytes it parses and
   refuses startup on any mismatch. Re-export after changing the policy.
   Existing launch commands without the flag retain their previous behavior.

The launch selection lasts in memory until reload. If a reviewed download
was renamed, reselect it before copying.

### Check the running policy

Open **Connect agent** and select **Tool settings**, **A server link** or
**My agent’s code**. Select **Guard is already running** if needed. Enter the same server name used by Guard. The verification panel
checks the local process independently from earlier audit events. Use
**Recheck** after restarting. On a watched audit the current status also
appears above the workspace. **Watch audit** and make a harmless test read
through the agent to confirm a new decision appears.

- Guard captures the SHA-256 of the exact file bytes it parsed. **Compare
  file** hashes a file up to 4 MiB in the browser. Whitespace differences
  count. Selecting a launch file also supplies an expected fingerprint.
- A saved-version match requires the console to re-read and validate the
  matching local revision. **View version** opens it in Policy history.
- Check transport, port, approval channel and mode separately. Observe mode
  does not enforce blocks. The file digest does not prove effective overrides,
  reviewer availability, upstream health, signature authenticity, policy
  coverage or what ran at the time of a historical event.
- This is trusted local reporting. It assumes a trusted OS account and state
  directory. A process with write access there can forge a report. Retain
  normal signature checks. Guard creates a private runtime marker in the
  state directory containing a hashed server binding, PID and start time,
  digest, transport, port, mode and approval channel. It removes the marker
  on normal shutdown. Stale process incarnations are ignored. The console
  exposes no marker file path, PID or policy contents through this API.
- Use this build for both the console and Guard. Old binaries, unsupported
  process identity, missing permissions and team-managed policies cannot
  supply this report. Multiple reporting instances with one name are
  ambiguous. Corrupt markers or more than 64 matching markers prevent a
  determination. Built-in MCP defaults have no file digest. For custom
  state directories launch with `--audit <dir>/audit-<name>.jsonl`.
  Uploaded snapshots alone never establish a running process.

### Custom agent registry

Use **Copy registry import** with a trusted local Python dictionary or
Node.js object called `tools`, keyed by tool name. Run the copied snippet
once in that context while the page stays open. Only names are sent.
The snippet contains a short-lived write-only credential. Never save it
in source, logs or shared clipboards. Starting another import replaces the
previous credential. Switching away cancels a pending import.

**Review draft** builds an unsigned policy in memory. It starts with
`write_high_impact` for every tool and `deny` for approval requests. These
defaults do not deny every clean-session call. Review every capability and
the [policy rules](POLICY.md) before use. No discovery step grants trust or
applies a draft. Reimport after registry changes. The SDK templates assume
text results and synchronous Python or asynchronous TypeScript handlers.
Adapt other handlers, preserve session identity, serialize calls per session,
stop on errors and return only the ingested result to the model.

## Inspect one audit

- **Overview** opens an example trace unless launched with a file. The
  bundled trace was recorded from a local Sidecar using synthetic calls and
  stub results. No email was sent. The example has its own unsigned hash
  chain, independent of any public key supplied for operator files.
- **Open audit** verifies a local JSONL snapshot up to 32 MiB. Use a
  dedicated, single-instance Guard audit file. Only open trusted files.
  To see new records automatically, run the command below with the
  file that belongs to your agent.
- An operator audit shows up to four tool branches. For more than four
  names, the three most recently seen appear individually and **Other tools**
  groups the rest. Select a branch to filter playback and the list. The example instead groups its seven checks by email operation.
  Counts refer to the latest 500 records, including any non-decision events
  in that window. The diagram summarizes decisions across sessions.
- **Tool access** aggregates the full verified file, including unused tools
  recorded by MCP pinning. Unchanged existing pins generate `tool_listed`
  once per process when listed again. A quarantine label records a historical
  quarantine. A former tool can remain visible after removal. Names declared
  in this tab appear separately for the matching named audit. The inventory
  is limited to 4,096 unique audit names and 160 bytes per name. The console
  flags incomplete inventory. It cannot infer current permissions. A dash in
  the capability column means there was no single recognized class recorded.
  **Audit trail** includes tool results and other events in chronological order.
- Search the latest 500 events with **/** or **Ctrl K** and filter by outcome. Select a row
  to inspect the rule, recorded flags and adjacent events. Adjacent records
  may belong to different sessions. A would-block decision did not stop the call. Permission
  to run does not prove an action succeeded. Other events include ingests
  and any event without a recognized decision.

```sh
bin/sylenix-guard console --audit ./state/audit-support-agent.jsonl
```

Use `--pubkey PATH` to require the audit signing key's public half.
By default the verifier checks sequence numbers and the hash chain only.
Neither method detects removal of a complete suffix without an independent
checkpoint. The console hides results if verification fails. Empty, partial
or legacy unchained files cannot be displayed. Follow mode polls every five
seconds while visible, caching by file identity, size and modification time.
Open **Audit source** for **Verify again** to force a full scan, or **Follow file**
to return from an imported snapshot to the file supplied at startup.
Each changed snapshot costs a full file read.
Use a regular file, not a symlink.

## Replay recorded decisions

**Overview** and **Live monitor** let you replay up to the latest 32 matching
decisions in the current view, oldest first at a fixed pace. Select a segment,
use the arrow keys, Home or End, or hover or focus a corresponding row. On
Overview the selected route lights up. Select the tool next to the playback
controls to inspect the recorded event. Replay only reads the displayed
audit metadata and never executes tools. A changed snapshot or filter resets
playback. New arrivals are highlighted on a followed feed. Reduced-motion
preferences suppress route and row animation.

## Live monitor

Open **Live monitor** to compare the last console check with the timestamp
of the newest audit event. Named audits and launch files refresh every five
seconds while visible and immediately on return to the tab. **Refresh now**
forces a fresh verification. A check more than 15 seconds overdue is marked
as such. The indicator describes the audit feed. It cannot establish whether
the agent process or an upstream service is running. Imported files and the
example are static.

The session list groups the most recent 500 records by agent and session
using temporary labels that change when the console process restarts.
Records without both identifiers remain unassigned. Select a session or use
**View session** from an event to see its decisions and ingests together.
State changes compare consecutive recorded flags within the visible window.
An initial tainted record alone cannot establish where the change happened.
Blocked totals exclude observe-mode warnings. A failed verification clears
the feed and the next successful poll restores it.

## From an event to a tested draft

1. In **Overview**, select a call in **Timeline** or step through the map.
   **Investigate session** locates the selected sequence in the verified
   session, including across page boundaries. Security insights and approval history
   also link to the matching event. Approval decisions remain external.
2. **Review policy** carries the tool and available flags to Policy editor.
   The audit does not prove the active policy. Import the appropriate file
   and check the server. **Tool access → Check coverage** compares recorded
   names with a draft server, without verifying deployed permissions.
3. Select **Use current draft as baseline** before editing. **Test changes**
   runs the same synthetic inputs through the Sidecar simulator for both
   drafts. The baseline lasts only for this review in this tab. Original
   arguments are unavailable. Confirm the initial flags and enter test JSON.
4. With the sample trace, **Load email example** supplies an illustrative
   policy for a local JSON writer. **Test draft and delivery** in Policy simulator
   pairs a scoped local draft with an external send. Neither tool runs.
   Do not apply local storage exceptions to tools that deliver messages.
5. **Save version** saves the policy locally without the synthetic inputs.
   In **Policy history**, picking a recent revision compares it with its predecessor.
   Deployment still requires a separate operator handoff.

## Session explorer

Open **Session explorer** to search the full audit by temporary session
label or last tool name. You can also open **Full timeline** from a recent
event that has a session label. Each explorer request verifies the selected
file again. The index shows up to 4,096 groups in order of last activity.
Events that lack an agent or session identifier appear as **Unassigned
events**. They may belong to unrelated sessions.

The timeline shows 100 events per page in audit order. Select a row to see
the timestamp, recorded rule and capability. Filter for blocked calls,
observe-mode warnings, tool results or changes in recorded state. The
first recorded taint or confidentiality flag may predate the available
history. **State changes** includes only a recorded false-to-true transition
between consecutive events in the same identified session. The comparison
includes earlier pages and is performed before applying filters.

These are audit observations. Neither a check nor an ingest establishes
that an external transaction completed. Refreshing a large audit requires
reading the whole chain. Partial or unverified results are discarded.

## Security insights

Open **Security insights** to review which tools and rules need attention
across the complete verified snapshot, independent of the 500 recent
activity records. The page shows the selected source, whether it is the
bundled synthetic sample or an operator audit, the verification type,
event coverage and time range. Sample data is marked **not live**; an
unsigned hash chain is labelled **signatures unchecked (not authenticated
identity)**. A waiting, empty or unverified source is shown as unavailable
or waiting, never as zero incidents.

The summary separates enforced decisions from observe-mode predictions.
Enforced decisions count native hook `check` records (`native-*` agents),
Sidecar `check` records with `allow`/`deny`, and MCP `allow`/`block`
records once each, shown separately. Observe predictions count
`observe` records that include a recorded `would_block` boolean. Approval
requests, approval metadata, ingests, discovery events and unrelated or
unrecognised records are excluded from decision rates and shown separately
in the coverage line. The enforced block rate and observe would-block rate
each display numerator and denominator, or **N/A (0 denominator)** when
there are no decisions of that kind.

The page lists top blocked tools and rules, observe would-block tools and
rules, and repeated denials grouped by temporary pseudonymous session label
and tool where both agent and session identifiers were recorded. Taint and
confidential flags are reported only as recorded; a missing boolean is
shown as **not recorded**, not as false. Related approval activity links to
**Approvals**. These are recorded decisions and predictions: allowed calls
do not prove execution, blocks do not prove an attack was attempted, and
no inference is made about leaks, false positives, risk or user identity.

The supporting-events list shows the latest matching decisions in the full
snapshot. Filter by outcome or recorded flag, or select a top tool, rule or
repeated-denial group to narrow the evidence. Select an event to inspect
its rule, recorded flags, nearby explanation and open its full session
timeline, including events older than the recent 500-record window.

The aggregator is bounded and discloses truncation. Top blocked/observe
tool lists are capped at 256 distinct groups, rule lists at 128 groups,
repeated-denial groups at 256 and matching evidence at the latest 200
records. Totals remain complete and distinct-group counts are retained;
incomplete lists are marked. Verification failure discards partial results
and clears stale data. Insights verify the full selected snapshot when
opened, refreshed, filtered or after a source change; the five-second
follow/monitor poll does not run a full insights scan. New events on the
same source mark the view stale until you select **Refresh insights**.
No raw arguments, secrets, tool output, paths, URLs, query strings, raw
identifiers or arbitrary audit metadata are returned to the page.

## Settings

Open **Settings** to control local console preferences. **Theme** supports
System (follow the operating system), Light and Dark and stays synchronized
with the top-bar theme button, which saves an explicit light or dark choice.
**Default landing view** selects the page opened at startup and after a
reload. **Timestamp presentation** switches display between UTC and the
browser's local timezone; every formatted timestamp includes an explicit
zone label. This applies to activity lists, event drawers, Live monitor,
Session explorer, Approvals, policy history/simulator labels and Security
insights. Canonical audit timestamps in the log and API responses are never
changed.

Preferences are stored for the current OS user in a separate minimal file
at `sylenix-guard/console-preferences.json` under the user configuration
directory (on Windows, `%APPDATA%\sylenix-guard\console-preferences.json`).
Only the three allowlisted enum values are stored. The directory and file
use private permissions where supported, and writes use a temporary file,
sync and atomic rename. Invalid or oversized values are rejected; corrupt
or non-regular files fall back to safe defaults (System, Overview, UTC).
**Reset preferences** asks for confirmation and rewrites the defaults.
Preferences persist across console restarts and random loopback ports and
never modify policies, drafts, active Guard settings or audit files.

The private link token and selected audit name remain in origin-scoped
browser session storage for this tab only and live in memory when session
storage is unavailable; the Settings page labels that lifetime and states
when storage is blocked. Preferences are not kept in browser storage and
never contain tokens, secrets or audit data.

Read-only runtime information shows the console version from `/status`, the
current source mode, verification status and coverage from the selected
source state, and the documented console limits. **Audit source**, **Policy
editor** and **Connect agent** link to the existing workflows. Settings never
shows private links, webhook secrets, signing keys, raw filesystem paths or
editable listener/security controls and cannot approve calls, change live
policy or manage remote machines.

## Prepare a policy

Start with the example or import a trusted Sidecar YAML or JSON policy
(up to 256 KiB). Edit tool names, capability classes, scoped directories and
the approval channel. Use Policy source for other fields. Check the
[policy reference](POLICY.md) before changing trust or egress permissions.
The console checks both parsers. Validation checks syntax and policy
structure, not the actual capabilities of your tools.

Export downloads an unsigned JSON draft with no comments. No signing key
is requested. Review the diff, sign if required and use the normal deployment
process. The browser cannot change a running agent, approve a pending call,
start a Sidecar or manage multiple machines. Closing the tab drops unsaved edits.

## Save, compare and restore versions

1. In **Policy editor**, import your existing policy and choose **Save
   version** to record a baseline. The console validates the normalized JSON
   with both parsers. Repeated saves of identical content share one version.
2. Edit and save a second version. In **Policy history**, choose the
   before and after versions. The after side can also use your current
   unsaved draft. The comparison shows changed fields, with arrays compared
   as whole values. Review the actual permission implications yourself.
3. **Restore to editor** copies a saved version into the editor after
   confirmation. It leaves saved versions and deployed policy files intact.
4. To prepare a rollout, review the selected version, check the review box,
   and select **Export reviewed policy**. Guard revalidates the stored bytes
   and checks their SHA-256 fingerprint. Validate the downloaded file with
   the displayed CLI command and follow your usual signing and deployment
   procedure. For rollback, use the same process with the previous version.
5. **Compare local file** checks an operator-selected copy against the
   selected version. An exact byte match, matching fields with different
   bytes and differing fields are distinct results. This does not validate
   a detached signature or confirm which policy a process loaded.

Saved versions are plain JSON under the operating system's user configuration
directory in `sylenix-guard/console-drafts` (on Windows,
`%APPDATA%\sylenix-guard\console-drafts`). The console never writes to a
runtime policy path. Protect this folder like the original policy and keep
credentials out of drafts. The file name is a content fingerprint, not a
signature. Trusted local operators control retention and backups. Versions
remain accessible to subsequent local console launches for the same OS
user, including when the audit source changes.

## Local trust boundary

The console is a separate process. It binds only to a random IPv4 loopback
port. Keep its private link out of logs and screenshots. The random token
moves from the URL fragment to per-tab session storage. Browser data requests
require the token and the exact local Host and Origin. An unbound console
can select a regular `audit-NAME.jsonl` in the default state directory.
It cannot take an arbitrary path from the browser. The browser sends
imported files to this local process. No remote assets, telemetry or
background network services are required. Only selected event metadata is
returned. The console omits session and principal identifiers, argument keys,
argument values and result contents. Geist and Geist Mono are served locally
with their [font license](../cmd/sylenix-guard/console/OFL.txt).
Do not expose the console via port forwarding or a reverse proxy.
Use a trusted local machine and browser profile. Local processes with access
to the launch URL can read the allowed audit views.

The only agent import endpoint, `POST /registry/import`, checks the exact
Host, rejects browser Origins and requires a separate random, single-use
bearer credential valid for five minutes. It accepts only JSON arrays of
1–4,096 distinct names, at most 256 KiB total, each 1–128 ASCII letters,
digits, underscores, dots or hyphens. This endpoint has no read access,
policy or execution authority. Registry names are self-reported. The
console keeps them in memory and never adds them to the verified audit.

`POST /preferences`, `POST /preferences/save` and `POST /preferences/reset`
use the same exact Host, Origin and bearer checks, no-store responses and
Content-Security-Policy as the other console routes. Save and reset are
limited to 4 KiB and only write the separate user-config preferences file
described above.

Use `--no-open` for manual launch. Stop the console with Ctrl+C in its
terminal. Closing the browser alone leaves the process running.

## Policy simulator

Open **Policy simulator** to test the current draft on a selected server. You
can also start from a tool decision in the audit drawer. Only its tool name
and available flags carry over. Review the starting state and enter synthetic
JSON arguments. The audit omits argument values, so this cannot reconstruct
an original call. The example sequence is available for the starter tools.

The simulator evaluates up to 32 calls with a fresh Sidecar enforcement
engine per policy. Check **Ingest result** to model an allowed call returning
an untrusted result, subject to the tool trust setting. Denied calls and
approval requests do not ingest. Each step shows the resulting session
state. Compare with a local saved version for the same server to see how
the two sessions evolve independently. Each simulation request is limited
to 512 KiB including a policy of at most 256 KiB.

No tool, reviewer, audit writer or live session is used. Synthetic arguments
are sent to the local console for evaluation and are never stored by Guard.
The standalone simulator uses draft settings. **Simulate launch** uses the selected file and launch approval override. Neither can
simulate MCP dialogs, metadata negotiation or grant scopes. A request for
approval is a policy decision. Actual Sidecar webhook dispatch requires
explicit runtime configuration including the URL and secret file.

## Approvals

The console scans the selected verified audit and keeps a bounded window
of 500 approval entries. Filter by status or search for a tool, channel or
session label. Open the session when recorded. A new approval_requested
event precedes reviewer dispatch. An opaque reference, independent of
webhook credentials and request IDs, connects it to the Sidecar check or
MCP approval outcome. Neither the reference nor the approval payload is
projected to the browser. Elapsed time comes from paired audit timestamps.

Unresolved entries have no paired result in the window. The reviewer may
still be working, the process may have stopped, or the snapshot may be
incomplete. Historical decisions can lack a request, session or channel.
Automatic denials never create pending requests. Generic policy blocks and
observe-mode predictions are excluded. Denied includes reviewer errors.
Granted records permission only. Reviewers use the existing signed webhook
or native MCP dialog. **Edit draft channel** changes only the editor draft
when you select a channel. The console cannot sign, approve, deny or resend
requests, change a live policy, or hold webhook credentials.
