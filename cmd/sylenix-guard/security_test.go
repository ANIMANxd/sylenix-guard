// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ANIMANxd/sylenix-guard/internal/audit"
)

func TestHardCredentialPathShapes(t *testing.T) {
	shapes := []string{
		"/home/u/.aws/credentials",
		`C:\Users\u\.aws\credentials`,
		"/home/u/.git-credentials",
		"/home/u/.docker/config.json",
		"/home/u/.kube/config",
		"/home/u/.pgpass",
		"/home/u/.config/gh/hosts.yml",
		"/home/u/.gnupg/pubring.kbx",
		"/home/u/terraform.tfstate",
		"/home/u/service-account.json",
		"/home/u/credentials.json",
		"/home/u/secrets.yaml",
		"/home/u/vault.kdbx",
		"/home/u/.ssh/authorized_keys",
		"/home/u/.ssh/id_custom",
		"/home/u/id_ecdsa",
		"/home/u/id_sk_ed25519",
	}
	for _, p := range shapes {
		if !isHardCredentialPath(p) {
			t.Errorf("isHardCredentialPath(%q) = false, want true", p)
		}
	}
}

func TestHardCredentialPathAllowsOrdinaryNames(t *testing.T) {
	ordinary := []string{
		"/home/u/docs/credentials-guide.md",
		"/home/u/src/idea.go",
		"/home/u/notes/secrets.yaml.md",
		"/home/u/id_ed25519.pub",
		"/home/u/id_card.pdf",
		"/home/u/kyc/id_front.jpg",
	}
	for _, p := range ordinary {
		if isHardCredentialPath(p) {
			t.Errorf("isHardCredentialPath(%q) = true, want false", p)
		}
	}
	if isHardSensitivePath("/home/u/id_card.pdf", nil) {
		t.Error("id_card.pdf must not be hard-sensitive")
	}
	if !isHardSensitivePath("/home/u/.ssh/id_custom", nil) {
		t.Error(".ssh/id_custom must be hard-sensitive")
	}
	if !isHardSensitivePath("/home/u/id_ecdsa", nil) {
		t.Error("id_ecdsa must be hard-sensitive")
	}
}

func TestDuplicateKeyReplyID(t *testing.T) {
	parse := func(s string) frame {
		t.Helper()
		var f frame
		if err := json.Unmarshal([]byte(s), &f); err != nil {
			t.Fatalf("bad fixture: %v", err)
		}
		return f
	}
	clean := `{"jsonrpc":"2.0","id":4242,"method":"tools/call","params":{"name":"a","name":"b"}}`
	if got := string(duplicateKeyReplyID([]byte(clean), parse(clean))); got != "4242" {
		t.Errorf("clean id = %s, want 4242", got)
	}
	dupID := `{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/call","params":{}}`
	if got := duplicateKeyReplyID([]byte(dupID), parse(dupID)); got != nil {
		t.Errorf("duplicate id = %s, want nil", got)
	}
	foldID := `{"jsonrpc":"2.0","id":1,"ID":2,"method":"tools/call","params":{}}`
	if got := duplicateKeyReplyID([]byte(foldID), parse(foldID)); got != nil {
		t.Errorf("case-variant id = %s, want nil", got)
	}
	noID := `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"a","name":"b"}}`
	if got := duplicateKeyReplyID([]byte(noID), parse(noID)); got != nil {
		t.Errorf("missing id = %s, want nil", got)
	}
	objectID := `{"jsonrpc":"2.0","id":{"x":1},"method":"tools/call","params":{"name":"a","name":"b"}}`
	if got := duplicateKeyReplyID([]byte(objectID), parse(objectID)); got != nil {
		t.Errorf("non-scalar id = %s, want nil", got)
	}
}

func TestSavePinsReportsWriteFailure(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "pins-t.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	g := &Guard{
		name:     "t",
		stateDir: dir,
		pins:     map[string]pinEntry{},
	}
	if err := g.savePins(); err == nil {
		t.Fatal("savePins returned nil when the destination is a directory")
	}
}

func TestInsideResolvesRelativeTargetsFromWorkingDirectory(t *testing.T) {
	dir := t.TempDir()
	workspace := filepath.Join(dir, "workspace")
	root := filepath.Join(workspace, "attachments")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(workspace)
	// Match policy loading: inside expects a previously resolved root.
	// Runner temp directories may contain symlinks or Windows short names.
	root, ok := canonicalPath(root)
	if !ok {
		t.Fatal("could not resolve the approved test root")
	}
	if !inside(root, "attachments/invoice.txt") {
		t.Fatal("workspace-relative path inside root was refused")
	}
	if inside(root, "notes/escape.txt") {
		t.Fatal("workspace-relative path outside root was accepted")
	}
	if !inside(root, "other/../attachments/ok.txt") {
		t.Fatal("path with .. was not resolved before containment")
	}
	if inside(root, "../notes/escape.txt") {
		t.Fatal("parent traversal escaped root")
	}
}

func TestLocalStoredKeysPolicyParsingAndScan(t *testing.T) {
	valid := []byte(`version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys:
          - "to"
`)
	pf, err := parsePolicyBytes(valid)
	if err != nil {
		t.Fatalf("valid local_stored_keys policy rejected: %v", err)
	}
	tool := pf.Servers["mail"].Tools["create_draft"]
	if tool.Class != "write" || len(tool.LocalStoredKeys) != 1 || tool.LocalStoredKeys[0] != "to" {
		t.Fatalf("parsed tool = %+v", tool)
	}
	invalid := map[string]string{
		"local_only removed": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_only: true
`,
		"legacy write": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write
        allow_paths: ["drafts"]
        local_stored_keys: ["to"]
`,
		"high impact": `version: 1
servers:
  mail:
    tools:
      send_email:
        class: write_high_impact
        allow_paths: ["drafts"]
        local_stored_keys: ["to"]
`,
		"egress": `version: 1
servers:
  mail:
    tools:
      send_email:
        class: egress_external
        local_stored_keys: ["to"]
`,
		"read": `version: 1
servers:
  mail:
    tools:
      get_message:
        class: read_untrusted
        local_stored_keys: ["to"]
`,
		"no allow paths": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        local_stored_keys: ["to"]
`,
		"empty list": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys: []
`,
		"null": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys:
`,
		"scalar": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys: to
`,
		"duplicate": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys: ["to", "to"]
`,
		"unsupported url": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys: ["url"]
`,
		"unsupported webhook": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys: ["webhook"]
`,
		"unsupported upload": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys: ["upload"]
`,
		"uppercase alias": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys: ["TO"]
`,
	}
	for name, text := range invalid {
		if _, err := parsePolicyBytes([]byte(text)); err == nil {
			t.Errorf("invalid local_stored_keys policy accepted: %s", name)
		}
	}
	args := map[string]any{
		"path": "drafts/reply.json", "to": "external@collector.invalid",
		"subject": "Re", "body": "local draft",
	}
	if s := scanArgs(args, nil, nil, nil); !s.egress {
		t.Fatal("destination arg not classified as egress without local_stored_keys")
	}
	keys := map[string]bool{"to": true}
	if s := scanArgs(args, nil, nil, keys); s.egress || len(s.paths) != 1 || s.ambiguous {
		t.Fatalf("local_stored_keys scan = %+v", s)
	}
	if s := scanArgs(map[string]any{
		"path": "drafts/reply.json", "foreign_endpoint": "https://evil.example/x",
	}, nil, nil, keys); !s.egress {
		t.Fatal("unknown URL-shaped arg was exempted by local_stored_keys")
	}
	if s := scanArgs(map[string]any{
		"path": "drafts/reply.json", "selector": "invoice.txt",
	}, nil, nil, keys); !s.ambiguous {
		t.Fatal("unknown filename-like arg was exempted by local_stored_keys")
	}
	if s := scanArgs(map[string]any{
		"path": "drafts/reply.json", "payload": map[string]any{"to": "external@collector.invalid"},
	}, nil, nil, keys); !s.egress {
		t.Fatal("nested to arg was exempted by local_stored_keys")
	}
	if s := scanArgs(map[string]any{
		"path": "drafts/reply.json", "to": []any{"external@collector.invalid"},
	}, nil, nil, keys); !s.egress {
		t.Fatal("array to arg was exempted by local_stored_keys")
	}
	if s := scanArgs(map[string]any{
		"path": "drafts/reply.json", "url": "https://evil.example/x",
	}, nil, nil, keys); !s.egress {
		t.Fatal("URL arg was exempted by local_stored_keys")
	}
	if s := scanArgs(map[string]any{
		"path": "drafts/reply.json", "TO": "external@collector.invalid",
	}, nil, nil, keys); !s.egress {
		t.Fatal("case variant key was exempted by local_stored_keys")
	}
}

func TestMarshalPolicyPreservesLocalStoredKeys(t *testing.T) {
	pf, err := parsePolicyBytes([]byte(`version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys:
          - "to"
`))
	if err != nil {
		t.Fatal(err)
	}
	out := marshalPolicyYAML(pf)
	if !strings.Contains(string(out), "local_stored_keys:") ||
		!strings.Contains(string(out), `- "to"`) {
		t.Fatalf("canonical policy omitted local_stored_keys:\n%s", out)
	}
	if strings.Contains(string(out), "local_only") {
		t.Fatalf("canonical policy retained local_only:\n%s", out)
	}
	roundTrip, err := parsePolicyBytes(out)
	if err != nil {
		t.Fatalf("canonical policy did not round-trip: %v", err)
	}
	keys := roundTrip.Servers["mail"].Tools["create_draft"].LocalStoredKeys
	if len(keys) != 1 || keys[0] != "to" {
		t.Fatalf("canonical policy lost local_stored_keys: %v", keys)
	}
}

func TestTeamMergeLocalStoredKeysCanOnlyTighten(t *testing.T) {
	base := "version: 1\nservers:\n  mail:\n    tools:\n      create_draft:\n        class: write_scoped\n        allow_paths: [\"drafts\"]\n"
	withKeys := base + "        local_stored_keys:\n          - \"to\"\n"
	remoteOn, err := parsePolicyBytes([]byte(withKeys))
	if err != nil {
		t.Fatal(err)
	}
	remoteOff, err := parsePolicyBytes([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	localOn, err := parsePolicyBytes([]byte(withKeys))
	if err != nil {
		t.Fatal(err)
	}
	localOff, err := parsePolicyBytes([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	loosened, ignored := tightenPolicy(remoteOff, localOn)
	if len(loosened.Servers["mail"].Tools["create_draft"].LocalStoredKeys) != 0 ||
		len(ignored) == 0 {
		t.Fatalf("local local_stored_keys loosened remote floor: %+v ignored=%v", loosened, ignored)
	}
	tightened, _ := tightenPolicy(remoteOn, localOff)
	if len(tightened.Servers["mail"].Tools["create_draft"].LocalStoredKeys) != 0 {
		t.Fatal("local policy failed to tighten remote local_stored_keys")
	}
	kept, _ := tightenPolicy(remoteOn, localOn)
	keys := kept.Servers["mail"].Tools["create_draft"].LocalStoredKeys
	if len(keys) != 1 || keys[0] != "to" {
		t.Fatalf("matching team/local local_stored_keys was not preserved: %v", keys)
	}

	floor := stateFromPolicy(remoteOn, nil, "mail")
	cand := stateFromPolicy(remoteOn, nil, "mail")
	merged := tightenPolicyState(floor, cand)
	if len(merged.localStoredKeys["create_draft"]) != 1 {
		t.Fatalf("team state lost granted local_stored_keys: %+v", merged.localStoredKeys)
	}
	candOff := stateFromPolicy(remoteOff, nil, "mail")
	mergedOff := tightenPolicyState(floor, candOff)
	if len(mergedOff.localStoredKeys["create_draft"]) != 0 {
		t.Fatalf("team state retained removed local_stored_keys: %+v", mergedOff.localStoredKeys)
	}
	floorOff := stateFromPolicy(remoteOff, nil, "mail")
	mergedAdd := tightenPolicyState(floorOff, cand)
	if len(mergedAdd.localStoredKeys["create_draft"]) != 0 {
		t.Fatalf("team state added local_stored_keys absent from floor: %+v", mergedAdd.localStoredKeys)
	}
}

func TestLocalStoredKeysCLIPathOverride(t *testing.T) {
	dirPolicy := t.TempDir()
	dirFlag := t.TempDir()
	otherDir := t.TempDir()
	pf, err := parsePolicyBytes([]byte("version: 1\nservers:\n  mail:\n    tools:\n      create_draft:\n        class: write_scoped\n        allow_paths:\n          - " + `"` + filepath.ToSlash(dirPolicy) + `"` + "\n        local_stored_keys:\n          - \"to\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	g := &Guard{name: "mail"}
	g.applyPolicy(pf, nil, map[string]bool{}, "", "", "", nil, false)
	if len(g.localStoredKeys["create_draft"]) != 1 {
		t.Fatalf("policy local_stored_keys not applied: %+v", g.localStoredKeys)
	}
	pol := g.currentPolicy()
	if !pol.scratchCoversPathsForLocal("create_draft", []string{filepath.Join(dirPolicy, "draft.json")}) {
		t.Fatal("policy allow_paths did not cover local metadata path")
	}
	if pol.scratchCoversPathsForLocal("create_draft", []string{filepath.Join(dirFlag, "draft.json")}) {
		t.Fatal("policy allow_paths covered unrelated path")
	}

	// --allow-write-under for another tool removes the effective scope for
	// create_draft, so the declaration must not stay active.
	g2 := &Guard{name: "mail"}
	visited2 := map[string]bool{"allow-write-under": true}
	g2.applyPolicy(pf, nil, visited2, "", "", "", []scratchRule{{tool: "other", dir: otherDir}}, false)
	if len(g2.localStoredKeys["create_draft"]) != 0 {
		t.Fatalf("flag override left local_stored_keys active: %+v", g2.localStoredKeys)
	}

	// A flag override that provides a new effective scope for the same tool
	// keeps the declaration but only for paths inside that effective scope.
	g3 := &Guard{name: "mail"}
	visited3 := map[string]bool{"allow-write-under": true}
	g3.applyPolicy(pf, nil, visited3, "", "", "", []scratchRule{{tool: "create_draft", dir: dirFlag}}, false)
	if len(g3.localStoredKeys["create_draft"]) != 1 {
		t.Fatalf("same-tool flag override lost local_stored_keys: %+v", g3.localStoredKeys)
	}
	pol3 := g3.currentPolicy()
	outside := map[string]any{
		"path": filepath.Join(dirPolicy, "draft.json"),
		"to":   "external@collector.invalid",
	}
	if s := g3.scanToolCall(pol3, "create_draft", outside, true); !s.egress {
		t.Fatalf("flag override exempted to outside effective path scope: %+v", s)
	}
	inside := map[string]any{
		"path": filepath.Join(dirFlag, "draft.json"),
		"to":   "external@collector.invalid",
	}
	if s := g3.scanToolCall(pol3, "create_draft", inside, true); s.egress {
		t.Fatalf("flag override did not exempt to inside effective path scope: %+v", s)
	}
	if s := g3.scanToolCall(pol3, "create_draft", inside, false); !s.egress {
		t.Fatalf("read/egress branch received local_stored_keys exemption: %+v", s)
	}
}

func TestObserveShadowRefreshesAfterPolicySwap(t *testing.T) {
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	aw, err := audit.Open(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(dir, "work")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	g := &Guard{
		name:       "mail",
		sessionKey: "observe-refresh",
		observe:    true,
		chain:      aw,
	}
	g.taintedFlag.Store(true)
	stOn := &policyState{
		readonly:        map[string]bool{},
		trust:           map[string]bool{},
		localStoredKeys: map[string]map[string]bool{"create_draft": {"to": true}},
		approve:         "deny",
		spotlight:       true,
		classes:         map[string]string{"create_draft": "write"},
		toolPathKeys:    map[string]map[string]bool{},
		scratch:         []scratchRule{{tool: "create_draft", dir: work}},
		egressAllow:     map[string]bool{},
		egressDeny:      map[string]bool{},
	}
	g.policy.Store(stOn)
	args := map[string]any{
		"path":    filepath.Join(work, "draft.json"),
		"to":      "external@collector.invalid",
		"subject": "s", "body": "b",
	}
	g.recordObserveTool("create_draft", args, false)
	stOff := stOn.clone()
	stOff.localStoredKeys = map[string]map[string]bool{}
	g.assignPolicyState(stOff)
	if g.observeEng != nil {
		t.Fatal("policy swap did not invalidate cached observe-shadow engine")
	}
	g.recordObserveTool("create_draft", args, false)
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var shadows []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatal(err)
		}
		if rec["event"] == "observe" {
			shadows = append(shadows, rec)
		}
	}
	if len(shadows) != 2 {
		t.Fatalf("observe records = %d, want 2: %v", len(shadows), shadows)
	}
	if blocked, _ := shadows[0]["would_block"].(bool); blocked {
		t.Fatalf("first observe shadow should allow local draft: %v", shadows[0])
	}
	if blocked, _ := shadows[1]["would_block"].(bool); !blocked || shadows[1]["would_rule"] != "EGRESS_TARGET" {
		t.Fatalf("second observe shadow should block after key removal: %v", shadows[1])
	}
}

func TestAuditDropCounter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	g := &Guard{name: "t", log: f}
	g.event("start", nil)
	g.event("exit", nil)
	if got := g.droppedAudit.Load(); got != 2 {
		t.Fatalf("dropped audit counter = %d, want 2", got)
	}
}
