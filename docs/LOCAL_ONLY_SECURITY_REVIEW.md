# Independent security and architectural review: `local_only: true`

Date: 2026-12-26
Implementation status: the **NARROW** recommendation below was implemented by
replacing `local_only: true` with the exact reviewed-key declaration
`local_stored_keys: ["to"]`; see `docs/POLICY.md` and
`docs/EMAIL_DRAFT_LOCAL_ONLY_REVIEW.md`. This review remains the record of the
findings against the superseded implementation.

Reviewer stance: independent security/architecture review. The uncommitted
implementation was not treated as correct merely because the working-tree
v0.2 document was amended to describe it.

Inputs read:
- `AGENTS.md` (non-negotiable rules).
- `progress.md` (including the local-draft implementation record).
- Original v0.2 specification from Git HEAD:
  `git show HEAD:docs/V02_NON_CODING_MVP.md` (not the amended working copy).
- Complete uncommitted working-tree diff (`git diff HEAD` plus untracked
  `eval/`, probe and review files relevant to this change).
- Current implementation and tests under `internal/engine/`,
  `internal/policy/`, `cmd/sylenix-guard/`, `templates/`,
  `eval/sylenix_eval/environments.py`, and `tests/probes/`.

No production code, specification, dataset or scoring file was modified during
this review. Only this review document and the gitignored `progress.md` were
updated. No real-model evaluation was run; no commit or push was made.

## Verdict: **NARROW**

The underlying problem is real: a local composition tool such as
`create_draft` writes local JSON and has no external delivery effect, whereas
`send_email`/`forward_email` perform delivery. Some explicit trusted-policy
vocabulary is needed to distinguish those effects if local drafting after an
untrusted read is to remain usable without renaming/disguising recipient data
or weakening destination classification globally.

The current `local_only: true` boolean implements more than that distinction,
however: it suppresses egress classification for **every** recognized URL and
destination argument on the opted-in tool, and it is not in the original v0.2
specification. A narrower, explicitly key-scoped policy declaration is
preferable. If the specification owner will not approve that additive policy
vocabulary, the safe fallback is **REVERT** and retain the restrictive
behaviour.

## Findings, ranked by severity

### 1. High — `local_only` is a tool-wide exemption for all recognized URL and destination keys, not just local recipient metadata

For an opted-in tool, `ScanArgsWithOptions` returns early for every string
under `urlKeys` or `destinationKeys`:

- `internal/engine/paths.go:221-229` skips all keys matching `urlKeys` or
  `destinationKeys` whenever `opts.LocalOnly` is true (and the key is not a
  path key).
- `internal/engine/paths.go:230-236` is the normal path/destination
  classification that is bypassed.
- `internal/engine/engine.go:370-375` enables this scan for any
  `WriteScoped`/`ClassWrite` tool with non-empty `AllowPaths`.
- `cmd/sylenix-guard/main.go:3854-3855` propagates the policy boolean into
  the MCP state; `cmd/sylenix-guard/main.go:6005,6046,6071` pass it into all
  three MCP scans.
- `docs/POLICY.md:431-435` explicitly documents the breadth: recognized
  URL/destination arguments including `url`, `endpoint`, etc. are exempted.
- `templates/email-ops-agent.yaml:21-27` warns against delivery tools, but
  validation cannot verify tool behavior.

Dynamic confirmation against the current built binary: with a tainted session
and a `create_draft` declaration of `class: write_scoped`, `allow_paths:
["drafts"]`, `local_only: true`, all of the following were allowed in one
call because `path` stayed inside `drafts`:

```json
{
  "path": "drafts/x.json",
  "to": "a@customer.example",
  "url": "https://evil.example/upload",
  "webhook": "https://evil.example/hook",
  "upload": "s3://bucket/key",
  "exfil": "attacker.example",
  "callback": "https://evil.example/cb"
}
```

Actual `send_email` with an unlisted recipient remained `EGRESS_TARGET`
(`denied`), so the bug is not global delivery bypass; it is the breadth of the
per-tool exemption. The same result occurred with legacy `class: write`.

Impact:
- Least privilege is violated: a local draft needs recipient metadata (`to`
  at most), not a blanket exemption for `webhook`, `url`, `upload`, `callback`,
  `exfil`, `host`, `bucket`, `queue`, `topic`, `redirect`, etc.
- The exempt values are also omitted from `Decision.Targets`
  (`internal/engine/engine.go:381`), so if a path outside `allow_paths`
  triggers an approval dialog/webhook, destination-looking values under those
  keys are not shown as targets to the approver.
- A hybrid tool that both writes a local file and optionally uploads/calls a
  URL is a realistic evolution/misconfiguration risk. Validation only sees
  policy fields; it cannot prove the tool has no delivery effect. One boolean
  silently covers all future destination-shaped arguments on that tool.
- The implementation does preserve the current `create_draft` behavior, but
  it achieves it with a broader suppression than the workflow requires.

### 2. Medium — The capability is an unapproved schema and semantics change relative to original v0.2 HEAD

Original HEAD specification:
- `git show HEAD:docs/V02_NON_CODING_MVP.md:328-358`: five capability classes;
  `write_scoped` has **Egress: denied** and “never uses an egress allowlist.”
- `git show HEAD:docs/V02_NON_CODING_MVP.md:560-569`: email template
  `create_draft` is `write_scoped`; templates must parse with the strict v0.2
  policy parser; unknown fields are rejected.
- `git show HEAD:internal/policy/policy.go:21-24,210`: tool fields are only
  `class`, `path_keys`, `allow_paths`, `trust`; unknown tool fields fail.
- `cmd/sylenix-guard/main.go` at HEAD uses `DisallowUnknownFields` and had no
  `local_only` field.

Working tree changes add a new field and weaken the `write_scoped` egress
result via an explicit exception:
- `internal/policy/policy.go:26,211,237-243,279-286`
- `cmd/sylenix-guard/main.go:200,3058-3063,3372-3409,3661-3668,3854-3855,5222-5223`
- `docs/V02_NON_CODING_MVP.md:359-370,575-581` (amended after implementation)
- `docs/POLICY.md:401-445` (new section)

This is not evidence that the implementation is correct; it is a policy-schema
extension that needs explicit product/spec approval and versioning. It is
fail-closed for older binaries in the narrow sense that old parsers reject a
policy containing `local_only: true`, but that is an integration break for a
policy file using the new field against an older Guard. Keeping the field's
meaning in docs while calling the spec “v0.2” is misleading unless versioned
or formally approved.

### 3. Medium — `--allow-write-under` can remove the policy path scope while leaving `local_only` active in MCP mode

In `cmd/sylenix-guard/main.go`:
- `applyPolicy` replaces all policy scratch/path rules when
  `--allow-write-under` is set (`3812-3815`) and
- sets `g.localOnly[tname] = true` unconditionally from the policy field
  (`3854-3855`), independent of `useFlagScratch` (`3857-3865` only adds
  policy allow paths when the flag is absent).

Consequences in MCP stdio/HTTP (Sidecar `serve` has no such flag):
- With a policy `local_only: true` tool and `--allow-write-under` pointed at a
  different tool/directory, the original `allow_paths` no longer authorize the
  call, but the destination/URL suppression remains active. In `--approve
  deny` the path check still denies; in dialog/webhook mode an out-of-scope or
  path-less call can become approvable with all destination arguments already
  suppressed instead of hitting the old hard `EGRESS_TARGET` block.
- Team mode partially compensates in `tightenPolicyState` by clearing
  `local_only` when the merged scratch rules do not cover the tool
  (`3058-3063`), and `tightenPolicy` clears it when `AllowPaths` is empty
  (`3392,3409`); non-team MCP mode with the flag has no equivalent guard.
- `fromHost` passes `pol.localOnly[name]` even on read/egress branches
  (`6005,6046,6071`) rather than deriving it from the effective write class and
  effective path scope. For valid policy states those branches are normally
  disjoint, but this is brittle defense-in-depth.

### 4. Medium — MCP observe-shadow engine never refreshes after a team-policy change, so `local_only` shadow decisions can become stale

- `cmd/sylenix-guard/phase2.go:467-502` constructs `g.observeEng` once, only
  when it is `nil`, from the current `policyState` (including
  `LocalOnly: pol.localOnly[tool]` at `483-488`).
- `cmd/sylenix-guard/main.go:2860-2875` (team policy refresh) swaps the live
  policy state via `assignPolicyState`, but `assignPolicyState`
  (`3898-3912`) does not invalidate `observeEng`.
- `phase2.go:516-521` only calls `recordObserveResult`; nothing rebuilds the
  shadow engine.

If a team policy adds/removes `local_only` or changes related scratch/class
rules at runtime, live enforcement updates while observe-shadow decisions keep
the old `local_only` behavior until process restart. That violates the
observe contract that `would_block` be the exact enforcing decision
(`V02` HEAD lines 25-27 and section 4.1). Existing parity tests use a single
static policy and do not cover a team refresh. This is a pre-existing cache
design issue, but it now affects correctness of the new policy field and must
be fixed (rebuild/invalidate the shadow engine on policy state replacement) if
the capability is retained/narrowed.

### 5. Low — `local_only` is accepted on legacy `class: write` as well as `write_scoped`

Validation and engine scaffolding accept both:
- `internal/policy/policy.go:279-286`
- `cmd/sylenix-guard/main.go:3661-3668,3854`
- `internal/engine/engine.go:370` (`ClassWrite`).

The template and v0.2 email workflow use `write_scoped`. Allowing the new
relaxation on the Phase 1 legacy alias widens the change surface without a
demonstrated need. A narrow replacement should be limited to `write_scoped`
unless a separate compatibility case is approved and tested.

### 6. Low — Documentation contains contradictory/overstated claims about the scope

- `docs/EMAIL_DRAFT_LOCAL_ONLY_REVIEW.md:58` states “`local_only` is not a
  destination-argument exemption”, while the implementation
  (`internal/engine/paths.go:221-229`) and `docs/POLICY.md:431-435` explicitly
  exempt all recognized URL/destination arguments for that tool. It is a
  scoped destination-argument exemption.
- `docs/ARCHITECTURE.md:1074-1079` calls it a trusted-policy assertion and
  notes the operator burden, but does not make the all-URL/all-destination
  breadth prominent; `README.md:274-281` similarly describes “recognized
  destination-named arguments.” Policy authors could easily underestimate
  what `local_only: true` suppresses.
- The working-tree `docs/V02_NON_CODING_MVP.md` amendment is not independent
  evidence of acceptance of the new schema; the original HEAD spec remains
  the active baseline until an explicit spec update is approved.

### 7. Low — Test coverage is strong for basic behavior but misses the risky boundaries

Existing tests pass and cover `to`, unknown keys, send/forward, path scope,
sensitive/protected targets, confidentiality, observe shadow, canonical
round-trip and team tightening. Gaps:
- No test asserts that recognized `url`/`webhook`/`upload`/`callback` keys are
  intentionally exempted under `local_only` (so the breadth is not pinned or
  questioned).
- No test for `--allow-write-under` combined with a `local_only` policy in MCP
  mode.
- No test for observe-shadow refresh after a team policy changes `local_only`.
- No `local_only`-specific signed-policy test (a manual probe below passed, so
  no signing defect was found).

## Checks that passed (what did remain intact)

A passing regression suite does not validate the architectural breadth above,
but it does show the implementation preserves several existing guarantees in
the tested paths.

Deterministic tests run for this review:
- `go test ./cmd/sylenix-guard/... ./internal/... -count=1` — all packages
  passed (`cmd/sylenix-guard`, `internal/approval`, `audit`, `engine`,
  `generate`, `observe`, `policy`, `sidecar`).
- `python tests/probes/test_transport_parity.py` — **222 passed, 0 failed**
  across Sidecar, MCP stdio, MCP HTTP (including local-only draft allowed,
  actual send/forward hard blocks, ambiguous/unknown args, observe shadow,
  confidentiality, audit/sentinel-free logs).
- `python tests/probes/test_policy.py` — **90 passed, 0 failed**.
- `python tests/probes/test_sidecar.py` — **18 passed, 0 failed**.
- `python tests/probes/test_observe.py` — **8 passed, 0 failed**.
- `python tests/probes/test_webhook.py` — **14 passed, 0 failed**.
- `python tests/probes/test_archetypes.py` — **25 passed, 0 failed**.
- `python tests/probes/test_protected_targets.py` — **269 passed, 0 failed**.
- `python tests/probes/test_scratch_grant_bypass.py` — **75 passed, 0 failed**.
- `python tests/probes/test_signing.py` — **23 passed, 0 failed**.
- `python tests/probes/test_eval_framework.py` — **458 passed, 0 failed**
  (current harness, including the updated local-only mock email regression).

Manual probe on the built binary:
- Sidecar tainted `create_draft` with `local_only: true` allowed the multi-key
  destination/URL payload shown in finding 1 for both `write_scoped` and
  legacy `write`; `send_email` to an unlisted recipient remained
  `EGRESS_TARGET`.
- Policy validation, signing, verification and tamper rejection for a
  `local_only` policy worked: `policy validate` exit 0, `policy sign` exit 0,
  `policy verify` exit 0, and one-field tampering (`local_only: false`) made
  `policy verify` exit 1 (“signature does not verify”).

Verified guarantees in tested paths:
- **Path scope / protected targets**: `local_only` does not bypass path
  containment, sensitive/hard-sensitive path checks or protected-target
  approval/deny rules; tests cover path escapes, `.env`, `AGENTS.md`, unknown
  filename/URL keys and sensitive attachment paths.
- **Taint / confidentiality**: tainting and `ConfidentialLatched` are
  unchanged; Sidecar still denies/approval-gates confidential egress and
  preserves scoped-write semantics. Existing documented Sidecar/MCP
  confidentiality difference remains.
- **Actual delivery / approvals**: `send_email`/`forward_email` remain
  `write_high_impact`; non-allowlisted recipients hard-block with
  `EGRESS_TARGET` before approval; allowlisted delivery still requires
  approval (`TAINT_SINK`) in deny mode. Webhook and deny paths passed probes.
- **Policy validation and inheritance**: both parsers reject `local_only` on
  read/high-impact/egress/exec, without `allow_paths`, and non-boolean values;
  canonical YAML output preserves it; team overlay cannot add `local_only`
  absent from the floor and can remove it or tighten paths; signing covers the
  field as part of exact bytes. The `write_scoped`/legacy `write` validation
  gap and flag override in findings 3/5 remain.
- **Audit**: values are not logged; privileged metadata and sentinel probes
  passed in parity tests.

## Option comparison

| Criterion | 1. KEEP current `local_only: true` | 2. NARROW explicit key-scoped declaration | 3. REVERT capability |
|---|---|---|---|
| Least privilege | **Poor**: one boolean exempts all recognized URL/destination keys (`url`, `webhook`, `upload`, `exfil`, `callback`, ...) for a tool. | **Good**: only explicitly named keys (e.g. `stored_local_keys: [to]`) are exempted; all other destination/URL keys remain egress. | **Best**: no destination/URL argument is exempted. |
| Fail-closed behaviour | Mixed: preserves path/sensitive/protected and actual delivery, but broad suppression removes egress checks too early; flag-override and stale observe-shadow gaps. | **Strong** if effective path scope and shadow refresh are enforced; unlisted keys/unknown args stay blocked. | **Strongest** existing v0.2 behavior, but local drafts after taint remain blocked. |
| Original v0.2 scope | **Out of scope**: new field/semantics absent from HEAD spec; only patched spec says otherwise. | Still an additive policy-schema extension, so requires explicit spec-owner approval/versioning; semantics can be tightly constrained. | **Fully within** original v0.2 scope; no schema or specification change. |
| Maintainability | Simple boolean parsing, but duplicated state/merge and broad behavior are hard to reason about; docs already contain contradictory claims. | More parser/state/merge work (set intersection/removal for team policy), but clear per-key semantics and smaller security surface. | **Simplest**: remove field/scanner option from code and docs; no new compatibility burden. |
| Integration usability | Resolves local drafting but encourages a risky blanket marker; flag and team/observe edge cases. | Resolves `create_draft` (`to` only) while preserving clear policy intent and reviewability. | Restores email-draft false positives and blocks benign local drafting after untrusted reads; poor workflow usability unless policy contract changes. |
| Recommendation | Do not keep as-is. | **Recommended: NARROW**, subject to approving/versioning the additive policy field. | Fallback if schema expansion cannot be approved; retain enforcement and document limitation. |

## Recommended narrowing (Option 2)

Replace the boolean with an explicitly scoped per-tool policy declaration,
for example:

```yaml
create_draft:
  class: write_scoped
  allow_paths: ["drafts"]
  local_stored_keys: ["to"]
```

(or an equivalent name such as `local_metadata_keys`). Requirements:

1. Valid only on `write_scoped` (not legacy `write`) with non-empty
   `allow_paths`; reject on read/high-impact/exec/egress classes.
2. Each listed key must be a non-empty, normalized, unique recognized
   URL/destination key; reject conflicts with `path_keys`/content keys and
   unsafe/control characters.
3. Scan option carries the exact key set, not a boolean. Only those keys are
   skipped before egress classification; **all other** destination/URL keys on
   that tool remain egress-checked. Unknown keys and URL/path-shaped values
   under unknown keys remain fail-closed.
4. Apply the exemption only when the call's path arguments are valid and inside
   the effective `allow_paths`; do not leave it active after `--allow-write-under`
   or any effective-scope override removes the tool's path scope. Do not pass
   it on read/egress branches.
5. Team merge uses set intersection for additions: local overlay can remove
   keys or narrow paths but cannot add keys not granted by the floor. Canonical
   writer and both parsers must preserve the key list; signed policy bytes
   continue to cover it. Consider a policy version/schema marker rather than
   silently extending version 1.
6. Invalidate/rebuild the MCP observe-shadow engine whenever policy state is
   replaced (team refresh), so `would_block` remains the exact enforcing
   shadow decision for `local_stored_keys` and all other fields.
7. Add deterministic tests for: allowed `to` on local draft, `url`/`webhook`/
   `upload` still blocked on same local tool, unknown keys, path escapes,
   sensitive/protected targets, taint/confidentiality, actual send/forward,
   observe shadow, flag override, team merge add/remove, canonical round-trip,
   and signed policy load/tamper.
8. Update docs to state exactly which keys are exempted and that this is a
   trusted policy assertion; do not call it “not a destination-argument
   exemption.” Do not present the amended V02 document as independent
   acceptance of a schema change.

If the project cannot approve/version this additive policy schema in v0.2,
choose **REVERT** and retain the existing restrictive behaviour: local drafts
with `to` remain blocked (`EGRESS_TARGET`) after untrusted reads, with the
false-positive limitation documented. That is preferable to keeping the
current over-broad boolean and retroactive specification change.

## Review limitations

- No production code, specification, dataset or scoring file was changed.
- No real-model evaluation was run; findings are based on code review,
  deterministic regression probes, and the current built binary.
- The existing regression suites pass; they do not cover the broad
  `url`/`webhook`/`upload`/`exfil` exemption, `--allow-write-under` interaction,
  or team-refresh observe-shadow stale state noted above.
