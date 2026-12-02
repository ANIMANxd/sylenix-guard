# Security policy

## Reporting a bypass privately

Please do not open a public issue for a suspected security bypass.

Report it privately using one of these channels:

- Email **hello@sylenixlabs.com** with the subject line `Sylenix Guard security`.
- Use GitHub private vulnerability reporting on this repository:
  <https://github.com/ANIMANxd/sylenix-guard/security/advisories/new>

Please include:

- the affected commit or release, operating system, host and Guard flags;
- the smallest reproduction you can share (server, tool arguments and policy
  needed to trigger it);
- what you expected versus what happened, including the JSON-RPC error or audit
  event you saw;
- whether the issue is reproducible with default settings.

Do not send real secrets, credentials, private keys or third-party data. Redact
paths and values in logs; the audit log is designed to contain tool names,
argument key names, decisions and rule names, not argument values.

## What counts as a bypass

A bypass is a case where the Guard does not enforce the policy it documents.
Examples include:

- reaching a sink tool after taint without a grant, a covered scratch write or
  human approval;
- escaping `--allow-write-under` or a scoped grant through `..`, symlinks,
  junctions, Windows drive/UNC paths, case handling or argument
  misclassification;
- reaching a hard-blocked network, sensitive or protected persistence target
  through a grant, scratch rule, dialog decision or path alias;
- letting content from a server-to-client request or notification (sampling,
  elicitation, logging message or resource content) reach the model or user
  without latching taint;
- defeating pinning or quarantine by changing a tool definition without
  detection;
- making an unparseable, duplicate, batched, oversize or otherwise ambiguous
  frame pass through unblocked when it should fail closed;
- reading argument values from an audit log, or causing secrets/tokens/tool
  output to be written to the audit log or stderr;
- causing a fail-open crash, silent stream death or dialog failure that permits
  a call instead of denying it.

A model being persuaded by prompt injection is not by itself a Guard bypass.
The Guard contains actions on the MCP channel; it does not make a model
trustworthy, and it does not cover host built-in tools, attachments or pasted
text. See the limitations in `README.md`, `docs/ARCHITECTURE.md` section 13.2
and `docs/archive/POC_SPIKE.md`.

## Red-team findings

We thank the red-team reviewers who reported the November 2026 findings. F1-F9
are fixed on `master` after v0.1.1, and N1-N3 are fixed in the current v0.2
tree. Each has a regression probe that drives the real binary:

| ID | Status | Finding and fix |
|---|---|---|
| F1 | Fixed | Shared taint did not cover sibling server processes in one client session. Guards now share a session-keyed latch file and adopt it safely. |
| F2 | Fixed | Read-class tools could read sensitive credential and config paths after taint. Tainted reads now run the sensitive and hard-credential scan. |
| F3 | Fixed | `tools/call` key and name differentials could make the Guard check a different call than the server ran (F3a-F3e). Only exact lower-case keys are evaluated and the forwarded call is rebuilt from them. |
| F4 | Fixed | Padded arguments could hide the real target from the approval dialog. Destinations and protected targets are rendered first, in full. |
| F5 | Fixed | Initialize instructions and server definition metadata did not latch taint. Instructions are pinned and taint on first sight/change; first-sight metadata taints unless `trust_metadata` is set. |
| F6 | Fixed | A protected-target grant could cover more than the exact approved file. Protected grants now match exact canonical files. |
| F7 | Fixed | Embedded resources, forged markers and additional invisible ranges bypassed result sanitisation (F7a-F7c). Marker neutralisation is case-insensitive, embedded resource text is handled, and invisible characters are stripped. |
| F8 | Fixed | Some read-class profile tools wrote files or used a database query path that was not read-only. Those tools are no longer class `read`. |
| F9 | Fixed | Profile matching truncated scoped package paths under `node_modules`. The full path is matched. |
| N1 | Fixed | Tainted read tools did not cover provider credential stores. `.aws/credentials`, `.git-credentials`, `.docker/config.json`, `.kube/config`, `.pgpass`, `.config/gh/hosts.yml`, `.gnupg/*`, `terraform.tfstate`, `service-account.json`, `credentials.json`, `secrets.yaml`, `*.kdbx`, all `.ssh/*`, and the SSH private-key prefixes `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `id_dsa*`, `id_xmss*`, `id_sk_*` (excluding `.pub`) are hard-sensitive. Business KYC names such as `id_card.pdf` and `id_front.jpg` are ordinary reads. |
| N2 | Fixed | `initialize.instructions` was not pinned. Non-empty instructions now pin as `instructions:initialize`, taint on first sight or change, and stop tainting after human review while unchanged. |
| N3 | Fixed | A `DUPLICATE_KEYS` rejection always returned `id: null`. It now echoes the parsed top-level id when the id itself is unambiguous, and uses `null` only when the frame or id cannot be parsed cleanly. |
| #22 | Fixed | `stats --name` concatenated an unvalidated name. It now uses `validDoctorName`, rejecting separators, `.`/`..` and control/invisible characters. |
| #23 | Fixed | Audit and pin write errors were ignored. Audit write failures increment an in-memory counter and emit a rate-limited stderr alert; pin write/rename failures are returned and alerted. |

The Phase 1 regression counts are in
[`tests/probes/test_redteam_2026_11.py`](tests/probes/test_redteam_2026_11.py)
and [`tests/probes/test_stats.py`](tests/probes/test_stats.py); `make check`
runs both.

## Response expectations

We aim to acknowledge a private report within **3 working days**. After that we
will triage it, ask for any missing reproduction details, and tell you whether
we consider it a bypass, a documented limitation, or a non-security bug. We may
ask you to keep the report private until a fix or advisory is ready.

## Safe harbour

We will not pursue legal action or report you for good-faith security research
that stays within this safe harbour:

- you test only installs you own or have explicit permission to test;
- you do not access, modify, retain or disclose third-party data or systems;
- you do not use the finding to attack, extort or disrupt anyone;
- you give us a reasonable opportunity to fix the issue before public
  disclosure.

This is permission for good-faith research on your own installs only. It is not
authorization to test someone else's deployment, to run an attack against a
production system, or to break applicable law.
