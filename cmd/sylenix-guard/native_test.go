// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ANIMANxd/sylenix-guard/internal/audit"
)

func nativeHome(t *testing.T) string {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"HOME", "USERPROFILE"} {
		t.Setenv(k, home)
	}
	t.Setenv("HERMES_HOME", filepath.Join(home, ".hermes"))
	t.Setenv("CLAUDE_CONFIG_DIR", "")
	return home
}

func TestNativeSettings(t *testing.T) {
	home := nativeHome(t)
	bin := filepath.Join(home, "Guard App", "guard")
	for id, src := range map[string]string{
		"hermes": "model: local\nmcp_servers:\n  demo:\n    command: python\n",
		"claude": `{"env":{"TEST":"keep_me"},"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"keep_me"}]}]}}`,
		"cursor": `{"version":1,"hooks":{"sessionEnd":[]}}`,
	} {
		path := nativePath(home, id)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		c := &localConsole{binary: bin}
		scan := func() nativeRoute {
			data, err := c.previewIntegration(home, id)
			var preview clientPreview
			if err != nil || json.Unmarshal(data, &preview) != nil || bytes.Contains(data, []byte("keep_me")) {
				t.Fatal(id, "scan")
			}
			return preview.Native
		}
		samples := []string{"", src}
		if id != "hermes" {
			samples = append(samples, `{"version":1,"hooks":{}}`, `{"version":1,"hooks":{"`+nativeEvents[id]+`":[]}}`)
		}
		for _, raw := range samples {
			write := func(s string) {
				if err := os.WriteFile(path, []byte(s), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if raw != "" {
				write(raw)
			}
			r := scan()
			if r.Action != "connect" {
				t.Fatal(id, r.Reason)
			}
			if raw != "" {
				write(raw + "\n")
				if c.applyIntegration(home, r.Pin) {
					t.Fatal("stale edit")
				}
				write(raw)
				r = scan()
			}
			if !c.applyIntegration(home, r.Pin) || c.applyIntegration(home, r.Pin) {
				t.Fatal(id, "apply or replay")
			}
			data, _, err := clientRead(path)
			if err != nil || !bytes.Contains(data, []byte("native-hook "+id)) || !bytes.Contains(data, []byte(nativeEvents[id])) {
				t.Fatal(id, "wrong entry")
			}
			if id != "hermes" && !json.Valid(data) {
				t.Fatal("bad json")
			}
			if id == "hermes" && !bytes.Contains(data, []byte("fail_closed: true")) || id == "cursor" && !bytes.Contains(data, []byte(`"failClosed":true`)) {
				t.Fatal("missing fail closed")
			}
			undo := scan()
			if undo.Action != "disconnect" || undo.Audit == "" {
				t.Fatal(id, "no undo")
			}
			write(strings.Replace(string(data), "native-hook", "changed", 1))
			if c.applyIntegration(home, undo.Pin) || scan().Action != "" {
				t.Fatal("modified hook")
			}
			write(string(data))
			if !c.applyIntegration(home, scan().Pin) {
				t.Fatal(id, "restore")
			}
			data, err = os.ReadFile(path)
			if raw == "" && !os.IsNotExist(err) || string(data) != raw {
				t.Fatal(id, "restore mismatch")
			}
		}
	}
}

func TestNativeDecisions(t *testing.T) {
	home := nativeHome(t)
	for _, file := range []string{"notes.md", ".env", "secrets.pem"} {
		if err := os.WriteFile(filepath.Join(home, file), []byte("private"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for id, tool := range map[string]string{"hermes": "read_file", "claude": "Read", "cursor": "Read"} {
		instance := strings.Repeat("a", 24)
		auditPath := filepath.Join(home, ".sylenix", "audit-"+nativeName(id, instance)+".jsonl")
		run := func(raw []byte, want bool) {
			var out bytes.Buffer
			if runNative([]string{id, instance}, bytes.NewReader(raw), &out) != 0 || !json.Valid(out.Bytes()) {
				t.Fatal(id, "bad hook output")
			}
			expected := map[string]string{"hermes": `"action":"block"`, "claude": `"permissionDecision":"deny"`, "cursor": `"permission":"deny"`}
			if strings.Contains(out.String(), expected[id]) == want || want && id != "cursor" && out.String() != "{}\n" || want && id == "cursor" && !strings.Contains(out.String(), `"permission":"allow"`) {
				t.Fatal(id, out.String())
			}
		}
		input := func(name, path string) []byte {
			b, _ := json.Marshal(map[string]any{"hook_event_name": nativeEvents[id], "tool_name": name, "tool_input": map[string]string{"file_path": path}, "cwd": home, "session_id": "private-token"})
			return b
		}
		root := filepath.Join(home, "project")
		if err := os.MkdirAll(root, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "notes.md"), []byte("private"), 0600); err != nil {
			t.Fatal(err)
		}
		run(input(tool, filepath.Join(root, "notes.md")), false)
		if !savePermissions(nativeName(id, instance), "missing", nativePermissions{Root: root, Documents: true}) {
			t.Fatal("save")
		}
		run(input(tool, "notes.md"), false)
		run(input(tool, filepath.Join(root, "notes.md")), true)
		run(append([]byte{0xef, 0xbb, 0xbf}, input(tool, filepath.Join(root, "notes.md"))...), true)
		for _, p := range []string{".env", "../notes.md", "secrets.pem", "missing.md", "notes.md:private", "https://example.com/page.md"} {
			run(input(tool, p), false)
		}
		for _, name := range []string{"terminal", "Shell", "Write", "WebFetch", "private-tool", "mcp__unknown"} {
			run(input(name, "notes.md"), false)
		}
		run([]byte(`{"tool_name":"Read","tool_name":"Shell"}`), false)
		run([]byte("malformed"), false)
		if err := audit.Verify(auditPath, nil); err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(auditPath)
		if bytes.Contains(data, []byte("private")) || bytes.Contains(data, []byte("notes.md")) {
			t.Fatal("leak")
		}
		if err := os.WriteFile(auditPath, []byte("invalid"), 0600); err != nil {
			t.Fatal(err)
		}
		run(input(tool, "notes.md"), false)
	}
}

func TestNativeUnsafeSettings(t *testing.T) {
	for _, s := range []string{"hooks:\n  pre_tool_call: []", "---\nmodel: safe", "'hooks': []"} {
		if _, ok := nativeHermes([]byte(s), "guard", false); ok {
			t.Fatal("ambiguous yaml")
		}
	}
	for _, s := range []string{`{"disableAllHooks":true}`, `{"hooks":{},"hooks":{}}`, `{"hooks":null}`, `{"hooks":{"PreToolUse":false}}`} {
		if _, ok := nativeJSON([]byte(s), "claude", "guard", false, &nativePlan{}); ok {
			t.Fatal("ambiguous json")
		}
	}
	if nativeCommand(filepath.Join(t.TempDir(), "a&b"), "claude", strings.Repeat("a", 24)) != "" {
		t.Fatal("shell syntax")
	}

}

func TestNativeConcurrency(t *testing.T) {
	home := nativeHome(t)
	name := nativeName("cursor", strings.Repeat("d", 24))
	done := make(chan bool, 6)
	for i := 0; i < 6; i++ {
		go func() { done <- nativeRecord(name, "Shell", "NATIVE_EXEC", "") }()
	}
	for i := 0; i < 6; i++ {
		if !<-done {
			t.Error("parallel audit failed")
		}
	}
	path := filepath.Join(home, ".sylenix", "audit-"+name+".jsonl")
	if err := audit.Verify(path, nil); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || bytes.Count(data, []byte("\n")) != 6 {
		t.Fatal("lost decision")
	}
}

func TestNativeReadBoundaries(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "outside.md")
	if err := os.WriteFile(outside, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	cwd := filepath.Join(root, "project")
	if err := os.Mkdir(cwd, 0700); err != nil {
		t.Fatal(err)
	}
	for _, args := range []map[string]any{
		{"path": outside}, {"path": "../outside.md"}, {"path": "x.md", "file_path": "x.md"}, {"path": "x.md", "command": "read"}, {"path": "x.md", "limit": -1},
	} {
		if nativeRead(cwd, args) {
			t.Fatal("unexpected scope")
		}
	}
	if err := os.Symlink(outside, filepath.Join(cwd, "linked.md")); err == nil && nativeRead(cwd, map[string]any{"path": "linked.md"}) {
		t.Fatal("symlink")
	}
	if err := os.WriteFile(filepath.Join(cwd, "README.md"), []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	if !nativeRead(cwd, map[string]any{"path": filepath.Join(cwd, "README.md")}) {
		t.Fatal("canonical absolute read rejected")
	}
	if runtime.GOOS == "windows" && !nativeRead(cwd, map[string]any{"path": strings.ToLower(filepath.Join(cwd, "README.md"))}) {
		t.Fatal("Windows case-insensitive absolute read rejected")
	}
}

func TestNativeNamedHermes(t *testing.T) {
	home := nativeHome(t)
	base := filepath.Dir(clientConfig(home, "hermes"))
	name := "testing-sylenix-guard"
	dir := filepath.Join(base, "profiles", name)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	raw := "mcp_servers:\n  demo:\n    command: python\n    args: [\"server.py\"]\n"
	for _, p := range []string{base, dir} {
		if err := os.WriteFile(filepath.Join(p, "config.yaml"), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{"..", "../default", "missing", "a/b", ""} {
		if clientConfig(home, "hermes:"+bad) != "" {
			t.Fatal("unsafe profile")
		}
	}
	c := localConsole{binary: filepath.Join(home, "guard")}
	for _, action := range []string{"connect", "disconnect"} {
		b, err := c.previewIntegration(home, "hermes:"+name)
		var scan clientPreview
		if err != nil || json.Unmarshal(b, &scan) != nil || len(scan.Profiles) != 1 || scan.Profiles[0] != name || len(scan.Routes) != 1 || scan.Native.Action != action || !c.applyIntegration(home, scan.Native.Pin) {
			t.Fatal(action, string(b))
		}
		original, _ := os.ReadFile(filepath.Join(base, "config.yaml"))
		actual, _ := os.ReadFile(filepath.Join(dir, "config.yaml"))
		if string(original) != raw || bytes.Contains(actual, []byte("native-hook")) != (action == "connect") {
			t.Fatal("wrong profile")
		}
	}
}

func TestNativeHermesCRLFAndBOM(t *testing.T) {
	raw := []byte("_config_version: 61\r\nproviders:\r\n  local:\r\n    api: http://127.0.0.1:1234/v1\r\nmodel:\r\n  provider: custom\r\n")
	for _, prefix := range [][]byte{nil, {0xef, 0xbb, 0xbf}} {
		input := append(append([]byte{}, prefix...), raw...)
		out, ok := nativeHermes(input, "guard", false)
		if !ok || !bytes.HasPrefix(out, append(append([]byte{}, prefix...), []byte("hooks:\r\n")...)) || !bytes.Contains(out, []byte("timeout: 8\r\n")) {
			t.Fatal("CRLF/BOM Hermes config rejected")
		}
		restored, ok := nativeHermes(out, "guard", true)
		if !ok || !bytes.Equal(restored, input) {
			t.Fatal("CRLF/BOM Hermes config did not restore byte-identically")
		}
	}
	if _, ok := nativeHermes([]byte("hooks:\r\n  pre_tool_call: []\r\n"), "guard", false); ok {
		t.Fatal("existing hooks accepted")
	}
}

func TestHermesApproval(t *testing.T) {
	dir := t.TempDir()
	if hermesApproved(dir, "guard") {
		t.Fatal("absent")
	}
	if err := os.WriteFile(filepath.Join(dir, "shell-hooks-allowlist.json"), []byte(`{"approvals":[{"event":"pre_tool_call","command":"guard"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if !hermesApproved(dir, "guard") || hermesApproved(dir, "other") {
		t.Fatal("wrong approval")
	}
	if err := os.WriteFile(filepath.Join(dir, "shell-hooks-allowlist.json"), []byte("\xef\xbb\xbf{\"approvals\":[{\"event\":\"pre_tool_call\",\"command\":\"guard\",\"approved_at\":\"2026-12-30T00:00:00Z\"}]}\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if !hermesApproved(dir, "guard") {
		t.Fatal("BOM/extra-field approval not detected")
	}
	for _, raw := range []string{`{"approvals":[{"event":"post_tool_call","command":"guard"}]}`, `{"approvals":[{"event":"pre_tool_call","command":"other"}]}`, `{"approvals":null}`, `not-json`} {
		if err := os.WriteFile(filepath.Join(dir, "shell-hooks-allowlist.json"), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if hermesApproved(dir, "guard") {
			t.Fatalf("unexpected approval for %s", raw)
		}
	}
}

func TestNativeHermesConsentFlow(t *testing.T) {
	home := nativeHome(t)
	base := filepath.Dir(clientConfig(home, "hermes"))
	name := "consent-flow"
	dir := filepath.Join(base, "profiles", name)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	original := []byte("_config_version: 61\r\nmodel:\r\n  provider: custom\r\n")
	config := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(config, original, 0600); err != nil {
		t.Fatal(err)
	}
	c := &localConsole{binary: filepath.Join(home, "Guard App", "guard.exe")}
	scan := func() clientPreview {
		t.Helper()
		b, err := c.previewIntegration(home, "hermes:"+name)
		var out clientPreview
		if err != nil || json.Unmarshal(b, &out) != nil {
			t.Fatal("preview", err)
		}
		return out
	}
	first := scan()
	if first.Native.Action != "connect" {
		t.Fatal("not connectable", first.Native.Reason)
	}
	if !c.applyIntegration(home, first.Native.Pin) {
		t.Fatal("connect")
	}
	installed := scan()
	if installed.Native.Action != "disconnect" || !installed.Native.NeedsConsent || !strings.Contains(installed.Native.Audit, "native-hermes-") {
		t.Fatalf("unexpected installed state: %+v", installed.Native)
	}
	planRaw, _, err := clientRead(config + ".guard-native.bak")
	var plan nativePlan
	if err != nil || json.Unmarshal(planRaw, &plan) != nil || !nativeID.MatchString(plan.ID) {
		t.Fatal("backup plan")
	}
	command := nativeCommand(c.binary, "hermes", plan.ID)
	if command == "" {
		t.Fatal("command")
	}
	approve := func(cmd string) {
		b, _ := json.Marshal(map[string]any{"approvals": []map[string]string{{"event": "pre_tool_call", "command": cmd}}})
		if err := os.WriteFile(filepath.Join(dir, "shell-hooks-allowlist.json"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	approve(command)
	if got := scan(); got.Native.NeedsConsent {
		t.Fatal("approval not detected")
	}
	approve(command + " extra")
	if got := scan(); !got.Native.NeedsConsent {
		t.Fatal("mismatched approval accepted")
	}
	approve(command)
	remove := scan()
	if remove.Native.Action != "disconnect" || !c.applyIntegration(home, remove.Native.Pin) {
		t.Fatal("disconnect")
	}
	if restored, err := os.ReadFile(config); err != nil || !bytes.Equal(restored, original) {
		t.Fatal("CRLF config not restored byte-identically")
	}
}

func TestNativeAuditUnavailableFailsClosed(t *testing.T) {
	home := nativeHome(t)
	dir := filepath.Join(home, ".sylenix")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	instance := strings.Repeat("e", 24)
	path := filepath.Join(dir, "audit-"+nativeName("hermes", instance)+".jsonl")
	if err := os.WriteFile(path, []byte("damaged\n"), 0600); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]any{"hook_event_name": "pre_tool_call", "tool_name": "read_file", "tool_input": map[string]string{"path": "README.md"}, "cwd": home, "session_id": "s"})
	var out bytes.Buffer
	if runNative([]string{"hermes", instance}, bytes.NewReader(payload), &out) != 0 || !strings.Contains(out.String(), "NATIVE_AUDIT_UNAVAILABLE") {
		t.Fatal("audit failure did not fail closed", out.String())
	}
}

func TestConsoleNativeStatusLabels(t *testing.T) {
	data, err := consoleFiles.ReadFile("console/integrations.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(data)
	for _, want := range []string{"Agent detected · Not connected", "Approval required", "Configured · Waiting for first tool call", "Decision recorded · Enforcement unverified", "Integration error", "Agent not detected", "Disconnected", "Protection is not active until Hermes approves this hook."} {
		if !strings.Contains(js, want) {
			t.Fatalf("missing console status text: %s", want)
		}
	}
	for _, old := range []string{"Installed · Awaiting activity", "Approval needed"} {
		if strings.Contains(js, old) {
			t.Fatalf("ambiguous old status text remains: %s", old)
		}
	}
}

func TestNativePermissionsWindowsCaseAndErrors(t *testing.T) {
	if runtime.GOOS == "windows" {
		home := nativeHome(t)
		root := filepath.Join(home, "project")
		if err := os.MkdirAll(filepath.Join(root, "GuardNotes"), 0700); err != nil {
			t.Fatal(err)
		}
		if !localFolder(strings.ToLower(root)) {
			t.Fatal("Windows lowercase workspace path rejected")
		}
		p := nativePermissions{Root: root, Notes: true}
		note := filepath.Join(root, "GuardNotes", "new.txt")
		if !p.permitsNote("hermes", "write_file", map[string]any{"path": strings.ToLower(note), "content": "demo"}) {
			t.Fatal("Windows lowercase note path rejected")
		}
	}
	home := nativeHome(t)
	root := filepath.Join(home, "project")
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(os.Getenv("HERMES_HOME"), 0700); err != nil {
		t.Fatal(err)
	}
	c := localConsole{binary: filepath.Join(home, "guard")}
	scan := func() nativeRoute {
		b, _ := c.previewIntegration(home, "hermes")
		var s clientPreview
		if json.Unmarshal(b, &s) != nil {
			t.Fatal("preview")
		}
		return s.Native
	}
	if !c.applyIntegration(home, scan().Pin) {
		t.Fatal("install")
	}
	r := scan()
	request := func(p nativePermissions) (bool, string) {
		raw, _ := json.Marshal(map[string]any{"Pin": r.Pin, "Permissions": p})
		return c.changePermissionsResult(home, raw)
	}
	if ok, reason := request(nativePermissions{Root: filepath.Join(home, "missing"), Documents: true}); ok || !strings.Contains(reason, "existing local workspace folder") {
		t.Fatalf("invalid folder reason = %v %q", ok, reason)
	}
	if ok, reason := request(nativePermissions{Root: root, Notes: true}); ok || !strings.Contains(reason, "GuardNotes") {
		t.Fatalf("missing GuardNotes reason = %v %q", ok, reason)
	}
	if err := os.MkdirAll(filepath.Join(root, "GuardNotes"), 0700); err != nil {
		t.Fatal(err)
	}
	if ok, reason := request(nativePermissions{Root: root, Notes: true}); !ok || reason != "" {
		t.Fatalf("valid save failed: %v %q", ok, reason)
	}
	if ok, reason := request(nativePermissions{Root: root, Documents: true}); ok || !strings.Contains(reason, "Scan again") {
		t.Fatalf("replay reason = %v %q", ok, reason)
	}
}

func TestNativePermissionChanges(t *testing.T) {
	home := nativeHome(t)
	dir := filepath.Join(home, "project")
	notes := filepath.Join(dir, "GuardNotes")
	if e := os.MkdirAll(notes, 0700); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"a.go", "a.md", "GuardNotes/old.txt", ".env", "id_rsa.txt"} {
		if e := os.WriteFile(filepath.Join(dir, name), nil, 0600); e != nil {
			t.Fatal(e)
		}
	}
	p := nativePermissions{Root: dir, Documents: true, Notes: true}
	for _, name := range []string{"a.go", ".env", "id_rsa.txt", "../a.md"} {
		if p.permitsRead(map[string]any{"path": filepath.Join(dir, name)}) {
			t.Fatal(name)
		}
	}
	if !p.permitsRead(map[string]any{"path": filepath.Join(dir, "a.md")}) {
		t.Fatal("doc")
	}
	p.Source = true
	if !p.permitsRead(map[string]any{"path": filepath.Join(dir, "a.go")}) {
		t.Fatal("source")
	}
	for _, name := range []string{"new.txt", "old.txt", "a.md", "../escape.txt", ".env", "secret.ps1"} {
		if p.permitsNote("hermes", "write_file", map[string]any{"path": filepath.Join(notes, name), "content": "demo"}) != (name == "new.txt") {
			t.Fatal(name)
		}
	}
	if e := os.MkdirAll(os.Getenv("HERMES_HOME"), 0700); e != nil {
		t.Fatal(e)
	}
	c := localConsole{binary: filepath.Join(home, "guard")}
	scan := func() nativeRoute {
		b, _ := c.previewIntegration(home, "hermes")
		var s clientPreview
		json.Unmarshal(b, &s)
		return s.Native
	}
	if !c.applyIntegration(home, scan().Pin) {
		t.Fatal("install")
	}
	r := scan()
	raw, _ := json.Marshal(map[string]any{"Pin": r.Pin, "Permissions": p})
	if !c.changePermissions(home, raw) || c.changePermissions(home, raw) || scan().Permissions != p {
		t.Fatal("save or replay")
	}
	if savePermissions(r.Audit, "missing", p) {
		t.Fatal("stale")
	}
	if !c.applyIntegration(home, scan().Pin) || c.changePermissions(home, raw) {
		t.Fatal("disconnect")
	}
}

func TestNativeNoteRequiresDirectPath(t *testing.T) {
	root := filepath.Join(nativeHome(t), "workspace")
	dir := filepath.Join(root, "GuardNotes")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	p := nativePermissions{Root: root, Notes: true}
	for _, tail := range []string{"other/../new.txt", "./new.txt", "../GuardNotes/new.txt"} {
		path := dir + string(filepath.Separator) + filepath.FromSlash(tail)
		if p.permitsNote("hermes", "write_file", map[string]any{"path": path, "content": "test"}) {
			t.Fatal("ambiguous path accepted")
		}
	}
}
