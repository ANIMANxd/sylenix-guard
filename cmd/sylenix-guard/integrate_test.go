// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClientIntegrations(t *testing.T) {
	t.Setenv("HERMES_HOME", "")
	for _, id := range []string{"hermes", "claude", "cursor", "openclaw"} {
		t.Run(id, func(t *testing.T) {
			home := t.TempDir()
			bin := filepath.Join(home, "Guard App", "sylenix-guard.exe")
			path := clientConfig(home, id)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			raw := []byte(`{"other":"private","mcpServers":{"tickets":{"command":"python","args":["a.py","--some"],"env":{"TOKEN":"private"}},"remote":{"url":"https://example.test"}}}`)
			if id == "openclaw" {
				raw = []byte(`{"other":"private","mcp":{"servers":{"tickets":{"transport":"stdio","command":"python","args":["a.py","--some"]},"remote":{"url":"https://example.test"}}}}`)
			}
			if id == "hermes" {
				raw = []byte("model: private\nmcp_servers:\n  tickets:\n    command: python\n    args:\n      - a.py\n      - --some\n  remote:\n    url: https://example.test\nother: keep\n")
			}
			write := func(data []byte) {
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			write(raw)
			preview := previewClient(home, id, bin)
			j, _ := json.Marshal(preview)
			if strings.Contains(string(j), "private") || len(preview.Routes) != 2 || preview.Routes[1].Action != "connect" || preview.Routes[0].Action != "" {
				t.Fatal(string(j))
			}
			apply := func(r clientRoute) error { return applyClient(home, bin, id, r.Name, r.Action, r.Pin) }
			r := preview.Routes[1]
			write(append(bytes.Clone(raw), '\n'))
			if apply(r) == nil {
				t.Fatal("stale preview accepted")
			}
			write(raw)
			if err := apply(r); err != nil {
				t.Fatal(err)
			}
			if apply(r) == nil {
				t.Fatal("replayed")
			}
			after, _ := os.ReadFile(path)
			entries, err := parseClient(id, after)
			if err != nil {
				t.Fatal(err)
			}
			var args []string
			if json.Unmarshal(entries["tickets"].fields["args"], &args) != nil || strings.Join(args, " ") != "--name tickets --approve deny -- python a.py --some" {
				t.Fatal("argument mismatch")
			}
			write(bytes.ReplaceAll(after, []byte("other"), []byte("other2")))
			undo := previewClient(home, id, bin).Routes[1]
			if undo.Action != "disconnect" || apply(undo) != nil {
				t.Fatal("disconnect failed")
			}
			got, _ := os.ReadFile(path)
			if !bytes.Equal(got, bytes.ReplaceAll(raw, []byte("other"), []byte("other2"))) {
				t.Fatal("restore changed unrelated fields")
			}
		})
	}
}

func TestConsoleIntegrationApply(t *testing.T) {
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	c := &localConsole{binary: filepath.Join(home, "guard"), host: "localhost", token: "test"}
	path := clientConfig(home, "claude")
	raw := `{"mcpServers":{"tickets":{"command":"python","args":["hidden_test_arg_743"]}}}`
	write := func(data string) {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(raw)
	post := func(route, data, token string, want int) string {
		req := httptest.NewRequest("POST", "http://localhost/integration"+route, strings.NewReader(data))
		req.Header.Set("Origin", "http://localhost")
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		c.ServeHTTP(w, req)
		if w.Code != want || strings.Contains(w.Body.String(), "hidden_test_arg_743") {
			t.Fatalf("unexpected response %d, wanted %d", w.Code, want)
		}
		return w.Body.String()
	}
	scan := func() string {
		var preview clientPreview
		if json.Unmarshal([]byte(post("", "claude", "test", 200)), &preview) != nil || len(preview.Routes) != 1 {
			t.Fatal("scan")
		}
		return preview.Routes[0].Pin
	}
	apply := func(key string, want int) { post("/apply", key, "test", want) }
	key := scan()
	post("/apply", key, "invalid", 403)
	apply(strings.Repeat("x", 64), 409)
	write(raw + " ")
	apply(key, 409)
	write(raw)
	apply(key, 409)
	key = scan()
	p := c.clientPlans[key]
	p.expires = time.Now().Add(-time.Minute)
	c.clientPlans[key] = p
	apply(key, 409)
	key = scan()
	fresh := scan()
	apply(key, 409)
	apply(fresh, 200)
	apply(fresh, 409)
	apply(scan(), 200)
	apply(fresh, 409)
	if got, err := os.ReadFile(path); err != nil || string(got) != raw {
		t.Fatal("settings not restored")
	}
}
