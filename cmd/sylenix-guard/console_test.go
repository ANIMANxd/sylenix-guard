// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/ed25519"
	"encoding/json"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ANIMANxd/sylenix-guard/internal/audit"
)

func TestConsoleBoundary(t *testing.T) {
	c := localConsole{host: "127.0.0.1:4567", token: "private"}
	test := func(host, origin, key, path, body string, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", "http://"+host+path, strings.NewReader(body))
		r.Header.Set("Origin", "http://"+origin)
		r.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		c.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s got %d want %d", path, w.Code, want)
		}
	}
	test("outside.example", c.host, c.token, "/status", "", 403)
	test(c.host, "outside.example", c.token, "/status", "", 403)
	test(c.host, c.host, "wrong", "/status", "", 403)
	test(c.host, c.host, c.token, "/status", "", 200)
	test(c.host, c.host, c.token, "/example", "", 200)
	test(c.host, c.host, c.token, "/follow", "", 422)
	test(c.host, c.host, c.token, "/verify", "", 422)
	test(c.host, c.host, c.token, "/apply", "", 404)
	test(c.host, c.host, c.token, "/policy", "version: 1\nservers:\n  local:\n    tools:\n      read_item:\n        class: read_untrusted\n", 200)
	test(c.host, c.host, c.token, "/policy", "version: 1\nunknown: true", 400)
	test(c.host, c.host, c.token, "/policy", strings.Repeat(" ", (256<<10)+1), 413)
}

func TestConsoleMCPEvents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	w, err := audit.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range []string{"allow", "block"} {
		if err := w.Write(audit.Record{"event": event}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	c := localConsole{path: path}
	body, err := c.follow(false)
	var out struct{ Events []consoleEvent }
	if err != nil || json.Unmarshal(body, &out) != nil || len(out.Events) != 2 ||
		out.Events[0].Decision != "deny" || out.Events[1].Decision != "allow" {
		t.Fatal("MCP event decisions lost")
	}
}

func TestConsoleSnapshot(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	w, err := audit.Open(path, priv)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 501; i++ {
		if err := w.Write(audit.Record{"event": "observe", "would_block": true, "would_rule": "TAINT_SINK", "tool": "save", "agent_id": "private-marker", "arg_keys": []string{"private-marker"}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	c := localConsole{path: path, key: pub}
	data, err := c.follow(false)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Count  int
		Events []consoleEvent
	}
	if json.Unmarshal(data, &out) != nil || out.Count != 501 || len(out.Events) != 500 || out.Events[0].Seq != 501 || out.Events[0].Decision != "would block" || strings.Contains(string(data), "private-marker") {
		t.Fatal("wrong snapshot or exposed private fields")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	wrong := localConsole{key: make(ed25519.PublicKey, 32)}
	if _, err := wrong.inspect(strings.NewReader(string(raw))); err == nil {
		t.Fatal("wrong key accepted")
	}
	for _, bad := range []string{string(raw[:len(raw)-1]), strings.Replace(string(raw), "save", "send", 1)} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if body, err := c.follow(true); err == nil || body != nil {
			t.Fatal("invalid chain displayed")
		}
	}
}

func TestConsoleCapabilityProjection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	w, err := audit.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, classes := range [][]string{{"read_untrusted"}, {"private-marker"}, {"read_sensitive", "private-marker"}} {
		if err := w.Write(audit.Record{"event": "check", "classes": classes, "arg_keys": []string{"private-marker"}, "session_id": "private-marker"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	c := localConsole{path: path}
	data, err := c.follow(true)
	var out struct{ Events []consoleEvent }
	if err != nil || json.Unmarshal(data, &out) != nil || len(out.Events) != 3 ||
		out.Events[2].Capability != "read_untrusted" || out.Events[1].Capability != "" || out.Events[0].Capability != "" || strings.Contains(string(data), "private-marker") {
		t.Fatal("console must project only known single capability classes")
	}
}

func TestConsoleLocalAssets(t *testing.T) {
	c := localConsole{host: "127.0.0.1:4567"}
	for path, want := range map[string]int{"/": 200, "/app.js": 200, "/onboarding.js": 200, "/hermes.png": 200, "/claude.svg": 200, "/cursor.svg": 200, "/sdk/python/sylenix_guard.py": 200, "/sdk/ts/sylenix_guard.ts": 200, "/sdk/python/test_sdk.py": 404, "/sdk/ts/sdk_test.ts": 404, "/launch.js": 200, "/replay.js": 200, "/style.css": 200, "/Geist.woff2": 200, "/GeistMono.woff2": 200, "/OFL.txt": 200, "/insights.js": 200, "/settings.js": 200, "/example.jsonl": 404} {
		r := httptest.NewRequest("GET", "http://"+c.host+path, nil)
		w := httptest.NewRecorder()
		c.ServeHTTP(w, r)
		if strings.HasPrefix(path, "/sdk/") && want == 200 && (w.Header().Get("Content-Type") != "application/octet-stream" || w.Header().Get("Content-Disposition") != "attachment; filename="+filepath.Base(path)) {
			t.Errorf("SDK download headers for %s", path)
		}
		if w.Code != want || w.Body.Len() == 0 || !strings.Contains(w.Header().Get("Content-Security-Policy"), "font-src 'self'") {
			t.Errorf("unexpected asset response for %s", path)
		}
	}
}

func TestConsoleWatchAndDiscovery(t *testing.T) {
	dir := t.TempDir()
	c := localConsole{host: "127.0.0.1:1234", token: "console", stateDir: dir}
	watch := func(name string, want int) string {
		t.Helper()
		r := httptest.NewRequest("POST", "http://"+c.host+"/watch", strings.NewReader(name))
		r.Header.Set("Origin", "http://"+c.host)
		r.Header.Set("Authorization", "Bearer console")
		w := httptest.NewRecorder()
		c.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("watch %q status %d", name, w.Code)
		}
		return w.Body.String()
	}
	for _, name := range []string{"", "..", "a/b", "a\\b", "x:secret", "/absolute", strings.Repeat("a", 65)} {
		watch(name, 400)
	}
	if !strings.Contains(watch("catalog", 200), "waiting") {
		t.Fatal("missing audit should wait")
	}
	path := filepath.Join(dir, "audit-catalog.jsonl")
	w, err := audit.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range []string{"tool_listed", "tool_pinned", "tool_quarantined"} {
		if err := w.Write(audit.Record{"event": event, "tool": "unused_" + event, "description": "private-marker"}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 501; i++ {
		if err := w.Write(audit.Record{"tool": "lookup", "event": "check", "decision": "allow"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	body := watch("catalog", 200)
	var out struct {
		Tools  []consoleTool
		Events []consoleEvent
	}
	if json.Unmarshal([]byte(body), &out) != nil || len(out.Events) != 500 || len(out.Tools) != 4 || out.Tools[0].Calls != 501 || out.Tools[1].Calls != 0 || !out.Tools[1].Listed || !out.Tools[3].Quarantined || strings.Contains(body, "private-marker") {
		t.Fatal("incorrect tool history")
	}
	if err := os.Symlink(path, filepath.Join(dir, "audit-link.jsonl")); err == nil {
		watch("link", 422)
	}
	if err := os.WriteFile(path, []byte("bad\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(watch("catalog", 422), "lookup") {
		t.Fatal("stale tools")
	}
	c.path = path
	watch("catalog", 400)
}

func TestConsoleRegistryScope(t *testing.T) {
	c := localConsole{host: "127.0.0.1:1234", token: "console"}
	var key string
	post := func(path, body, auth string, browser bool, want int) string {
		t.Helper()
		r := httptest.NewRequest("POST", "http://"+c.host+path, strings.NewReader(body))
		if browser {
			r.Header.Set("Origin", "http://"+c.host)
		}
		r.Header.Set("Authorization", "Bearer "+auth)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Import-Key", key)
		w := httptest.NewRecorder()
		c.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("path %s got %d want %d", path, w.Code, want)
		}
		return w.Body.String()
	}
	start := func() {
		var out struct{ Key string }
		if json.Unmarshal([]byte(post("/registry/start", "", "console", true, 200)), &out) != nil || len(out.Key) != 64 {
			t.Fatal("missing single-use token")
		}
		key = out.Key
	}
	start()
	post("/status", "", key, true, 403)
	post("/registry/import", "[]", "console", false, 403)
	post("/registry/import", "[]", key, true, 403)
	for _, body := range []string{"[]", `["a","a"]`, `["<script>"]`, `[{"name":"secret"}]`, strings.Repeat(" ", (256<<10)+1)} {
		post("/registry/import", body, key, false, 400)
	}
	post("/registry/import", `["b","a"]`, key, false, 204)
	post("/registry/import", `["c"]`, key, false, 403)
	if !strings.Contains(post("/registry/read", "", "console", true, 200), `["a","b"]`) {
		t.Fatal("missing registry")
	}
	post("/registry/read", "", "console", true, 410)
	start()
	post("/registry/cancel", "", "console", true, 200)
	post("/registry/import", `["c"]`, key, false, 403)
	start()
	c.registry.expires = time.Now().Add(-time.Second)
	post("/registry/import", `["c"]`, key, false, 403)
}

func TestConsoleDiscoveryAfterRestart(t *testing.T) {
	dir := t.TempDir()
	for _, expected := range []string{"tool_pinned", "tool_listed"} {
		path := filepath.Join(dir, expected+".jsonl")
		writer, err := audit.Open(path, nil)
		if err != nil {
			t.Fatal(err)
		}
		g := &Guard{stateDir: dir, name: "catalog", chain: writer, pins: make(map[string]pinEntry), quarantined: make(map[string]string)}
		if err := g.loadPins(false); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			g.inspectDefinitions("tool", "name", json.RawMessage(`{"tools":[{"name":"unused_tool","inputSchema":{"type":"object"}}]}`), "tools")
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		c := localConsole{path: path}
		data, err := c.follow(true)
		var result struct {
			Tools  []consoleTool
			Events []consoleEvent
		}
		if err != nil || json.Unmarshal(data, &result) != nil || len(result.Tools) != 1 || !result.Tools[0].Listed || result.Tools[0].Calls != 0 || result.Tools[0].Last.Event != expected {
			t.Fatalf("expected unused tool with %s, error %v", expected, err)
		}
		n := 0
		for _, e := range result.Events {
			if e.Event == expected {
				n++
			}
		}
		if n != 1 {
			t.Errorf("expected one %s per process, got %d", expected, n)
		}
	}
}

func TestConsoleBusyPort(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	busy := ln.Addr().(*net.TCPAddr).Port
	if port := suggestPort(busy); port == 0 || port == busy {
		t.Fatal("failed to suggest an alternative port")
	}
}

func TestConsoleSessionLabels(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.jsonl")
	writer, err := audit.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, ids := range [][2]string{{"agent-private", "session-private"}, {"agent-private", "session-private"}, {"other-private", "session-private"}, {"agent-private", "different-private"}, {"agent-private", ""}} {
		if err := writer.Write(audit.Record{"event": "check", "agent_id": ids[0], "session_id": ids[1], "decision": "allow", "tool": "read"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	c := localConsole{path: path}
	data, err := c.follow(true)
	var out struct{ Events []consoleEvent }
	if err != nil || json.Unmarshal(data, &out) != nil || len(out.Events) != 5 || strings.Contains(string(data), "private") {
		t.Fatal("session metadata leaked or missing")
	}
	e := out.Events
	if e[0].Session != "" || e[4].Session == "" || e[4].Session != e[3].Session || e[4].Session == e[2].Session || e[4].Session == e[1].Session {
		t.Fatal("session grouping mismatch")
	}
	next, err := c.follow(true)
	if err != nil || string(data) != string(next) {
		t.Fatal("labels changed during refresh")
	}
}

func TestConsoleVersions(t *testing.T) {
	c := localConsole{host: "127.0.0.1:1234", token: "private", draftDir: filepath.Join(t.TempDir(), "history")}
	post := func(route, body string, auth bool, status int) string {
		t.Helper()
		r := httptest.NewRequest("POST", "http://"+c.host+route, strings.NewReader(body))
		if auth {
			r.Header.Set("Origin", "http://"+c.host)
			r.Header.Set("Authorization", "Bearer private")
		}
		w := httptest.NewRecorder()
		c.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s: want %d got %d (%s)", route, status, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	const valid = "version: 1\nservers:\n  app:\n    tools:\n      lookup:\n        class: read_untrusted\n"
	post("/versions/save", valid, false, 403)
	post("/versions", "", false, 403)
	post("/versions/save", "version: 1\nunknown: field", true, 400)
	post("/versions/save", strings.Repeat(" ", draftLimit+1), true, 413)
	if post("/versions", "", true, 200) != "[]" {
		t.Fatal("invalid revision persisted")
	}
	var saved struct{ ID string }
	if err := json.Unmarshal([]byte(post("/versions/save", valid, true, 200)), &saved); err != nil || len(saved.ID) != 64 {
		t.Fatal("missing version ID")
	}
	post("/versions/save", valid, true, 200)
	post("/versions/save", strings.Replace(valid, "read_untrusted", "read_sensitive", 1), true, 200)
	var list []revision
	if err := json.Unmarshal([]byte(post("/versions", "", true, 200)), &list); err != nil || len(list) != 2 {
		t.Fatal("expected two unique versions")
	}
	post("/versions/read", "../policy.yaml", true, 400)
	if !strings.Contains(post("/versions/read", saved.ID, true, 200), "read_untrusted") {
		t.Fatal("saved version changed")
	}
	if err := os.WriteFile(filepath.Join(c.draftDir, saved.ID+".json"), []byte(valid), 0600); err != nil {
		t.Fatal(err)
	}
	post("/versions/read", saved.ID, true, 409)
	post("/versions/save", valid, true, 409)
}

func TestConsoleExplorer(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	w, err := audit.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 605; i++ {
		r := audit.Record{"event": "check", "agent_id": "hidden-agent", "session_id": "hidden-a", "decision": "allow", "tool": "read", "tainted": i >= 100}
		if i == 1 {
			r["session_id"] = "hidden-b"
		}
		if i == 2 {
			delete(r, "agent_id")
		}
		if i == 3 {
			r["event"] = "observe"
			r["would_block"] = true
		}
		if i == 101 {
			r["decision"] = "deny"
		}
		if err := w.Write(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	c := localConsole{path: path, host: "127.0.0.1:1234", token: "private"}
	query := func(id, page, filter string, status int) string {
		t.Helper()
		r := httptest.NewRequest("POST", "http://"+c.host+"/follow", nil)
		r.Header.Set("Origin", "http://"+c.host)
		r.Header.Set("Authorization", "Bearer private")
		r.Header.Set("X-Explore", id)
		r.Header.Set("X-Page", page)
		r.Header.Set("X-Outcome", filter)
		resp := httptest.NewRecorder()
		c.ServeHTTP(resp, r)
		if resp.Code != status || strings.Contains(resp.Body.String(), "hidden-") {
			t.Fatal("invalid status or raw identifiers")
		}
		return resp.Body.String()
	}
	if _, err := c.follow(false); err != nil {
		t.Fatal(err)
	}
	query("../bad", "0", "", 400)
	query("index", "-1", "", 400)
	query("index", "0", "invalid", 400)
	var index struct{ Sessions []sessionSummary }
	if json.Unmarshal([]byte(query("index", "0", "", 200)), &index) != nil || len(index.Sessions) != 3 {
		t.Fatal("lost historical sessions")
	}
	s := index.Sessions[0]
	if s.Events != 603 || s.Blocked != 1 || s.Shadow != 1 || s.TaintAt != 101 {
		t.Fatalf("incorrect session summary %+v", s)
	}
	var result struct {
		Total  int
		Events []traceRow
	}
	if json.Unmarshal([]byte(query(s.ID, "1", "", 200)), &result) != nil || len(result.Events) != 100 || result.Events[0].Seq != 103 {
		t.Fatal("bad event page")
	}
	if json.Unmarshal([]byte(query(s.ID, "0", "changes", 200)), &result) != nil || result.Total != 1 || result.Events[0].Seq != 101 || !result.Events[0].TaintChange {
		t.Fatal("bad transition")
	}
	if json.Unmarshal([]byte(query(s.ID, "0", "deny", 200)), &result) != nil || result.Total != 1 || result.Events[0].Seq != 102 {
		t.Fatal("shadow decision counted as denial")
	}
	if err := os.WriteFile(path, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(query(s.ID, "0", "", 422), "read") {
		t.Fatal("unverified events returned")
	}
}

func TestConsoleSimulation(t *testing.T) {
	p := `{"version":1,"approval":"webhook","servers":{"demo":{"tools":{"read":{"class":"read_sensitive"},"write":{"class":"write_high_impact"}}}}}`
	payload, _ := json.Marshal(map[string]any{"Policy": p, "Server": "demo", "Steps": []simulationStep{{"read", map[string]any{"id": "private-value"}, true}, {"write", map[string]any{}, true}}})
	if _, err := normalizeDraft([]byte(p)); err != nil {
		t.Fatal(err)
	}
	body, err := simulateDraft(payload)
	var results []simulationResult
	if err != nil || json.Unmarshal(body, &results) != nil || len(results) != 2 || !results[0].Confidential || !results[0].Ingested || results[1].Decision != "require_approval" || results[1].Ingested || strings.Contains(string(body), "private-value") {
		t.Fatalf("simulation: %s %v", body, err)
	}
	for _, tc := range []struct{ channel, want string }{{"deny", "deny"}, {"webhook", "require_approval"}, {"invalid", ""}} {
		override := append([]byte(`{"Approval":"`+tc.channel+`",`), payload[1:]...)
		result, err := simulateDraft(override)
		if tc.want == "" {
			if err == nil {
				t.Fatal("accepted invalid channel")
			}
			continue
		}
		if err != nil || json.Unmarshal(result, &results) != nil || len(results) != 2 || results[1].Decision != tc.want {
			t.Fatalf("channel %s: %s %v", tc.channel, result, err)
		}
	}
	for _, v := range []string{strings.Replace(string(payload), "{}", "null", 1), strings.Replace(string(payload), "{}", `{"k":1,"k":2}`, 1), string(payload) + "{}", strings.Replace(string(payload), "webhook", "dialog", 1)} {
		if _, e := simulateDraft([]byte(v)); e == nil {
			t.Fatal("accepted invalid simulation")
		}
	}
}
func TestConsoleApprovals(t *testing.T) {
	var a approvalLog
	a.visit(consoleEvent{Seq: 1, Event: "approval_requested", Tool: "pay"}, "private-ref", "webhook")
	a.visit(consoleEvent{Seq: 2, Event: "observe", Rule: "APPROVAL_GRANTED", Decision: "allow"}, "", "")
	a.visit(consoleEvent{Seq: 3, Event: "check", Rule: "TAINT_SINK", Decision: "deny"}, "", "")
	a.visit(consoleEvent{Seq: 4, Event: "check", Tool: "pay", Rule: "APPROVAL_DENIED", Decision: "deny"}, "private-ref", "")
	a.visit(consoleEvent{Seq: 5, Event: "approval", Decision: "once"}, "", "")
	a.visit(consoleEvent{Seq: 6, Event: "approval_requested"}, "private-ref2", "private-channel")
	b, _ := json.Marshal(a)
	if len(a.Items) != 3 || a.Items[0].Start != 1 || a.Items[0].Status != "Denied" || a.Items[0].Channel != "webhook" || a.Items[1].Status != "Granted" || a.Items[2].Status != "Unresolved" || strings.Contains(string(b), "private") {
		t.Fatal(string(b))
	}
}

func TestConsoleSelectedEvent(t *testing.T) {
	for _, tc := range []struct {
		raw   string
		page  int
		first int
	}{
		{"100", 0, 1}, {"101", 1, 101}, {"210", 2, 201}, {"211", -1, 0}, {"0", -2, 0}, {"bad", -2, 0},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/", nil)
			r.Header.Set("X-Explore", "unassigned")
			r.Header.Set("X-Page", "0")
			r.Header.Set("X-Event", tc.raw)
			scan, err := newExplorerScan(r)
			if tc.page == -2 {
				if err == nil {
					t.Fatal("accepted invalid selection")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for i := 1; i <= 210; i++ {
				scan.visit(consoleEvent{Seq: i}, true, true)
			}
			raw, err := scan.result(210)
			if tc.page == -1 {
				if err == nil {
					t.Fatal("silently substituted a different event")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var got struct {
				Page, Total int
				Events      []traceRow
			}
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatal(err)
			}
			if got.Page != tc.page || got.Total != 210 || len(got.Events) == 0 || len(got.Events) > 100 || got.Events[0].Seq != tc.first {
				t.Fatal("wrong session page")
			}
		})
	}
}
