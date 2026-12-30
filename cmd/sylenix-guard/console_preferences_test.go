// SPDX-License-Identifier: Apache-2.0
package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestConsolePreferencesDefaultsValidationPersistenceAndReset(t *testing.T) {
	dir := t.TempDir()
	prefPath := filepath.Join(dir, "sylenix-guard", "console-preferences.json")
	c := &localConsole{host: "127.0.0.1:1234", token: "private", prefPath: prefPath}

	// Existing authentication boundary, no-store and CSP apply to every route.
	for _, route := range []string{"/preferences", "/preferences/save", "/preferences/reset"} {
		r := httptest.NewRequest("POST", "http://"+c.host+route, strings.NewReader(""))
		w := httptest.NewRecorder()
		c.ServeHTTP(w, r)
		if w.Code != 403 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s allowed unauthenticated request", route)
		}
		r = httptest.NewRequest("POST", "http://outside.example"+route, strings.NewReader(""))
		r.Header.Set("Origin", "http://"+c.host)
		r.Header.Set("Authorization", "Bearer private")
		w = httptest.NewRecorder()
		c.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatalf("%s accepted invalid host", route)
		}
	}

	var defaults consolePreferences
	readRaw := consolePost(t, c, "/preferences", "", nil, 200)
	if err := json.Unmarshal(readRaw, &defaults); err != nil {
		t.Fatal(err)
	}
	if defaults != defaultPreferences() {
		t.Fatalf("defaults = %+v", defaults)
	}
	if strings.Contains(string(readRaw), "private") {
		t.Fatal("preference response leaked token")
	}

	valid := `{"theme":"dark","landing":"Security insights","time":"local"}`
	var saved consolePreferences
	if err := json.Unmarshal(consolePost(t, c, "/preferences/save", valid, nil, 200), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Theme != "dark" || saved.Landing != "Security insights" || saved.Time != "local" {
		t.Fatalf("saved = %+v", saved)
	}
	raw, err := os.ReadFile(prefPath)
	if err != nil {
		t.Fatal(err)
	}
	var stored map[string]any
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	if len(stored) != 3 || stored["theme"] != "dark" || stored["landing"] != "Security insights" || stored["time"] != "local" {
		t.Fatalf("persisted preferences not allowlisted: %s", raw)
	}
	if strings.Contains(string(raw), "private") || strings.Contains(string(raw), dir) {
		t.Fatal("preferences file contains sensitive data or paths")
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(prefPath); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("preferences file mode = %v, err %v", info.Mode().Perm(), err)
		}
		if info, err := os.Stat(filepath.Dir(prefPath)); err != nil || info.Mode().Perm() != 0o700 {
			t.Fatalf("preferences directory mode = %v, err %v", info.Mode().Perm(), err)
		}
	}
	entries, err := os.ReadDir(filepath.Dir(prefPath))
	if err != nil || len(entries) != 1 || entries[0].Name() != "console-preferences.json" {
		t.Fatalf("atomic write left temporary files: %v %v", entries, err)
	}

	// Invalid settings are rejected without touching the stored file.
	before := string(raw)
	for name, body := range map[string]string{
		"empty":        "",
		"not-json":     "theme=dark",
		"unknown":      `{"theme":"dark","landing":"Overview","time":"utc","token":"private"}`,
		"missing":      `{"theme":"dark","landing":"Overview"}`,
		"theme":        `{"theme":"neon","landing":"Overview","time":"utc"}`,
		"landing":      `{"theme":"dark","landing":"../etc","time":"utc"}`,
		"time":         `{"theme":"dark","landing":"Overview","time":"mars"}`,
		"duplicate":    `{"theme":"dark","theme":"light","landing":"Overview","time":"utc"}`,
		"fold-collide": `{"Theme":"dark","theme":"dark","landing":"Overview","time":"utc"}`,
		"type":         `{"theme":true,"landing":"Overview","time":"utc"}`,
		"trailing":     valid + `{}`,
	} {
		_ = consolePost(t, c, "/preferences/save", body, nil, 400)
		after, err := os.ReadFile(prefPath)
		if err != nil || string(after) != before {
			t.Fatalf("%s: invalid save changed stored preferences", name)
		}
	}
	_ = consolePost(t, c, "/preferences/save", strings.Repeat(" ", preferencesBodyLimit+1), nil, 413)
	after, err := os.ReadFile(prefPath)
	if err != nil || string(after) != before {
		t.Fatal("oversized save changed stored preferences")
	}

	// A new console process on another random loopback port reads the same file.
	next := &localConsole{host: "127.0.0.1:5678", token: "different-token", prefPath: prefPath}
	var reloaded consolePreferences
	if err := json.Unmarshal(consolePost(t, next, "/preferences", "", nil, 200), &reloaded); err != nil {
		t.Fatal(err)
	}
	if reloaded != saved {
		t.Fatalf("preferences did not persist: %+v", reloaded)
	}

	// Reset restores safe defaults and leaves policies, drafts and audits alone.
	policyDir := filepath.Join(dir, "sylenix-guard", "console-drafts")
	if err := os.MkdirAll(policyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	draft := filepath.Join(policyDir, "draft.json")
	policy := filepath.Join(dir, "policy.yaml")
	audit := filepath.Join(dir, "audit-test.jsonl")
	for path, content := range map[string]string{draft: `{"draft":true}`, policy: "version: 1\n", audit: "{\"event\":\"start\"}\n"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var reset consolePreferences
	if err := json.Unmarshal(consolePost(t, next, "/preferences/reset", "", nil, 200), &reset); err != nil {
		t.Fatal(err)
	}
	if reset != defaultPreferences() {
		t.Fatalf("reset = %+v", reset)
	}
	raw, err = os.ReadFile(prefPath)
	if err != nil || !strings.Contains(string(raw), `"theme":"system"`) || !strings.Contains(string(raw), `"time":"utc"`) {
		t.Fatalf("reset not persisted: %s %v", raw, err)
	}
	for path, want := range map[string]string{draft: `{"draft":true}`, policy: "version: 1\n", audit: "{\"event\":\"start\"}\n"} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Fatalf("preferences touched unrelated file %s", path)
		}
	}
	var defaultsAgain consolePreferences
	if err := json.Unmarshal(consolePost(t, next, "/preferences", "", nil, 200), &defaultsAgain); err != nil || defaultsAgain != defaultPreferences() {
		t.Fatalf("reset not readable: %+v %v", defaultsAgain, err)
	}
}

func TestConsolePreferencesSafeFallbacks(t *testing.T) {
	dir := t.TempDir()
	prefPath := filepath.Join(dir, "console-preferences.json")
	c := &localConsole{host: "127.0.0.1:1234", token: "private", prefPath: prefPath}
	// Corrupt, oversized, or non-regular files fall back to defaults safely.
	for name, raw := range map[string]string{
		"corrupt":   "{",
		"unknown":   `{"theme":"dark","landing":"Overview","time":"utc","private":"marker"}`,
		"badvalue":  `{"theme":"neon","landing":"Overview","time":"utc"}`,
		"duplicate": `{"theme":"dark","theme":"light","landing":"Overview","time":"utc"}`,
	} {
		if err := os.WriteFile(prefPath, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		var got consolePreferences
		if err := json.Unmarshal(consolePost(t, c, "/preferences", "", nil, 200), &got); err != nil {
			t.Fatal(err)
		}
		if got != defaultPreferences() {
			t.Fatalf("%s: fallback = %+v", name, got)
		}
	}
	if err := os.Remove(prefPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(prefPath, 0o700); err != nil {
		t.Fatal(err)
	}
	var got consolePreferences
	if err := json.Unmarshal(consolePost(t, c, "/preferences", "", nil, 200), &got); err != nil || got != defaultPreferences() {
		t.Fatal("directory preferences path was followed instead of defaults")
	}
	_ = consolePost(t, c, "/preferences/save", `{"theme":"light","landing":"Overview","time":"utc"}`, nil, 500)
}
