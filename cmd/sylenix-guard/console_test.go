// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	for path, want := range map[string]int{"/": 200, "/app.js": 200, "/style.css": 200, "/Geist.woff2": 200, "/GeistMono.woff2": 200, "/OFL.txt": 200, "/example.jsonl": 404} {
		r := httptest.NewRequest("GET", "http://"+c.host+path, nil)
		w := httptest.NewRecorder()
		c.ServeHTTP(w, r)
		if w.Code != want || w.Body.Len() == 0 || !strings.Contains(w.Header().Get("Content-Security-Policy"), "font-src 'self'") {
			t.Errorf("unexpected asset response for %s", path)
		}
	}
}
