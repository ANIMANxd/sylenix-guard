# Sylenix Guard v0.4.0 release notes

## What changes

Run `sylenix-guard console` to inspect decisions, trace sessions, review approval
history, simulate policy changes and export drafts. Drafts do not change a
running policy. Keep the private loopback URL to yourself.

**Connect agent** offers two distinct ways to control tools. Choose the MCP
wrapper for an existing local server. Choose native permissions for a
restricted profile with absolute paths. Native hooks deny MCP calls they see.
Start with a dedicated workspace and document reads only. The optional
GuardNotes folder must already exist. See [setup](LOCAL_CONSOLE.md).

Hermes 1.1.2 on Windows was exercised with real model calls in local customer-flow testing. Approve the exact
hook in a foreground Hermes terminal for the chosen profile. Until approved,
Hermes can run tools without invoking Guard. OpenClaw, Claude Code and Cursor native
hooks remain experimental. Their configuration and synthetic hook responses
were tested, but live enforcement has not been established.

## Install, upgrade and rollback

1. For a published release, verify the [signed checksum list and archive](INSTALL.md#release-artifacts-and-verification)
   before installation. For a source build, use Go 1.27.5 or a later patched
   toolchain with CGO disabled. Run `make build`.
2. Close clients and stop active Guard processes before replacing a binary.
   Back up client settings, policies, audit and state directories, preserving
   permissions. Keep the old executable separately. Retain the exact installed
   path because client commands reference it.
3. Replace the executable, run `sylenix-guard --version` and confirm 0.4.0.
   For a fresh MCP installation inspect `sylenix-guard install --dry-run`
   before applying. Existing wrappers at the same path need no rewrite.
4. Reopen the client. Check the audit on a harmless operation and confirm the
   outcome in the host. Native grants are separate from MCP authorization.
   Existing preview users should review any saved permissions before use.
5. To roll back, disconnect native hooks and console-managed servers through
   v0.4.0 first. Revoke stale host approvals. Stop clients, restore the previous
   executable and compatible settings, and retain new audit evidence separately.
   Do not resume sessions across a gap in verified history. The v0.3.0 binary
   cannot manage the new hooks.

## Security review

This was a focused source review and regression pass, not third-party certification.
Reviewed loopback binding, exact Host and Origin checks, bearer authentication,
registry import pairing, request bounds, client configuration snapshots, permission
changes, hook decisions and audit output. Registry import uses its own expiring
credential and rejects browser origins. Client changes recheck the preview and
use server-selected settings paths. Permission changes are installation-specific.

The review found that cleaning a note path before comparing it could discard
ambiguous components. Guard now rejects noncanonical note paths, checks filename
locality and confirms the actual parent directory identity. See
`TestNativeNoteRequiresDirectPath`. This does not make checking and writing one
atomic operation. Use trusted local directories without concurrent writers.
Guard cannot control a host that skips a hook or changes its arguments after
the check. An audit decision records what Guard returned, not what the host did.

The first Windows dependency scan with Go 1.27.2 reported eight standard-library
findings. The release workflow's Go 1.27.5 passed
`go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...`. Do not distribute
the earlier local build.

## Reproduction and publication boundary

- Build v0.3.0 from its tag in a separate directory and build the candidate.
  Run `python tests/probes/test_release_upgrade.py OLD_BINARY NEW_BINARY`.
  The Windows run used a locally assembled unsigned ZIP following the release
  layout. Both fresh and upgrade runs covered eight isolated MCP configurations,
  byte-stable repeated installation and semantic restoration on uninstall.
- Windows `make check` passed on Go 1.27.5. Linux and macOS builds compiled
  for amd64 and arm64. Their runtime tests remain pending. Browser
  checks used temporary homes and synthetic calls for Hermes, Claude Code, Cursor and the experimental OpenClaw bridge.
- Before tagging, ensure all new source, embedded assets, tests and documents
  are included in the release commit. Review screenshots and logs for private
  information separately. Require green platform CI on the exact commit.
- A tag triggers public distribution. Verify the resulting signature bundle,
  checksums and actual package-manager installations against published artifacts.
  Local ZIP validation cannot establish these results.
