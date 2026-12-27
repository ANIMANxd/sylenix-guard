# Local console preview

Build from the working tree with `make build`. The published v0.3.0 binaries
predate this preview. On Windows, double-click **Guard Console.cmd** in the
repository root or drag a Guard audit file onto it. On other platforms run
`bin/sylenix-guard console`. The command opens your default browser.

## Inspect one audit

- **Overview** opens an example trace unless launched with a file. The
  bundled trace was recorded from a local Sidecar using synthetic calls and
  stub results. No email was sent. The example has its own unsigned hash
  chain, independent of any public key supplied for operator files.
- **Open audit** verifies a local JSONL snapshot up to 32 MiB. Use a
  dedicated, single-instance Guard audit file. Only open trusted files.
  To see new records automatically, run the command below with the
  file that belongs to your agent.
- With an operator audit, the decision diagram groups recorded checks by
  **Allowed**, **Observe mode** and **Blocked**. Select a branch to filter
  the list. The example instead groups its seven checks by email operation.
  Counts refer to the latest 500 records, including any non-decision events
  in that window. The diagram summarizes decisions across sessions.
- **Tool access** shows the latest decision per tool name in that window.
  It cannot tell you which permissions are currently deployed. A dash in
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
start a Sidecar or manage multiple machines. Closing the tab drops drafts.

## Local trust boundary

The console is a separate process. It binds only to a random IPv4 loopback
port. Keep its private link out of logs and screenshots. The random token
moves from the URL fragment to per-tab session storage. All data requests
require the token and the exact local Host and Origin. The browser sends
imported files to this local process. No remote assets, telemetry or
background network services are required. Only selected event metadata is
returned. The console omits session and principal identifiers, argument keys,
argument values and result contents. Geist and Geist Mono are served locally
with their [font license](../cmd/sylenix-guard/console/OFL.txt).
Do not expose the console via port forwarding or a reverse proxy.
Use a trusted local machine and browser profile. Local processes with access
to the launch URL can read the configured audit view.

Use `--no-open` for manual launch. Stop the console with Ctrl+C in its
terminal. Closing the browser alone leaves the process running.
