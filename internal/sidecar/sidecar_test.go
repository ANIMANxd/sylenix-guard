// SPDX-License-Identifier: Apache-2.0

package sidecar

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ANIMANxd/sylenix-guard/internal/audit"
	"github.com/ANIMANxd/sylenix-guard/internal/engine"
)

func testServer(t *testing.T, max int) *httptest.Server {
	t.Helper()
	cfg := engine.Config{
		Approval:       "deny",
		Tools:          map[string]engine.ToolConfig{},
		MaxSessions:    max,
		SessionIdleTTL: time.Hour,
	}
	cfg.Tools["read_ticket"] = engine.ToolConfig{Class: engine.ReadUntrusted}
	cfg.Tools["get_customer"] = engine.ToolConfig{Class: engine.ReadSensitive}
	cfg.Tools["send_email"] = engine.ToolConfig{Class: engine.WriteHighImpact}
	eng := engine.New(cfg, func() time.Time { return time.Unix(1700000000, 0) })
	sc, err := New(Config{Engine: eng, Version: "test", Mode: "enforce"})
	if err != nil {
		t.Fatal(err)
	}
	return httptest.NewServer(sc.Handler())
}

func post(t *testing.T, url, body string) (int, map[string]any) {
	t.Helper()
	resp, err := http.Post(url, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestUnavailableAuditFailsClosed(t *testing.T) {
	w, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := New(Config{Engine: engine.New(engine.Config{}, nil), Audit: w})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(sc.Handler())
	defer srv.Close()
	for _, endpoint := range []string{"check", "ingest"} {
		code, _ := post(t, srv.URL+"/v1/"+endpoint, `{"agent_id":"a","session_id":"s","tool":"get_ticket"}`)
		if code != 503 {
			t.Fatalf("%s returned %d with failed audit", endpoint, code)
		}
	}
}

func TestCheckIsolationEmptySessionAndStrictJSON(t *testing.T) {
	srv := testServer(t, 100)
	defer srv.Close()
	code, out := post(t, srv.URL+"/v1/check",
		`{"agent_id":"a","session_id":"A","server":"s","tool":"read_ticket","arguments":{}}`)
	if code != 200 || out["decision"] != "allow" {
		t.Fatalf("clean = %d %v", code, out)
	}
	code, _ = post(t, srv.URL+"/v1/ingest",
		`{"agent_id":"a","session_id":"A","server":"s","tool":"read_ticket","content":"untrusted"}`)
	if code != 200 {
		t.Fatalf("ingest = %d", code)
	}
	code, out = post(t, srv.URL+"/v1/check",
		`{"agent_id":"a","session_id":"B","server":"s","tool":"send_email","arguments":{}}`)
	if code != 200 || out["decision"] != "allow" {
		t.Fatalf("session B polluted: %d %v", code, out)
	}
	code, out = post(t, srv.URL+"/v1/check",
		`{"agent_id":"a","session_id":"A","server":"s","tool":"send_email","arguments":{}}`)
	if code != 200 || out["decision"] != "deny" || out["rule"] != "TAINT_SINK" {
		t.Fatalf("session A sink = %d %v", code, out)
	}
	code, out = post(t, srv.URL+"/v1/check",
		`{"agent_id":"a","session_id":"","server":"s","tool":"read_ticket","arguments":{}}`)
	if code != 400 || out["rule"] != "UNPARSEABLE_CALL" {
		t.Fatalf("empty session = %d %v", code, out)
	}
	code, _ = post(t, srv.URL+"/v1/check",
		`{"agent_id":"a","agent_id":"b","session_id":"A","server":"s","tool":"read_ticket","arguments":{}}`)
	if code != 400 {
		t.Fatalf("duplicate key = %d", code)
	}
	code, _ = post(t, srv.URL+"/v1/check",
		`{"agent_id":"a","session_id":"A","server":"s","tool":"read_ticket","arguments":{},"bogus":1}`)
	if code != 400 {
		t.Fatalf("unknown field = %d", code)
	}
}

func TestCheckConfidentialAndSessionLimit(t *testing.T) {
	srv := testServer(t, 1)
	defer srv.Close()
	code, _ := post(t, srv.URL+"/v1/check",
		`{"agent_id":"a","session_id":"A","server":"s","tool":"read_ticket","arguments":{}}`)
	if code != 200 {
		t.Fatalf("first = %d", code)
	}
	post(t, srv.URL+"/v1/ingest",
		`{"agent_id":"a","session_id":"A","server":"s","tool":"read_ticket","content":"x"}`)
	code, out := post(t, srv.URL+"/v1/check",
		`{"agent_id":"a","session_id":"A","server":"s","tool":"get_customer","arguments":{"customer_id":"C1"}}`)
	if code != 200 || out["decision"] != "allow" || out["confidential"] != true {
		t.Fatalf("read_sensitive = %d %v", code, out)
	}
	code, out = post(t, srv.URL+"/v1/check",
		`{"agent_id":"a","session_id":"B","server":"s","tool":"read_ticket","arguments":{}}`)
	if code != 503 || out["rule"] != "SESSION_LIMIT" {
		t.Fatalf("session limit = %d %v", code, out)
	}
}

func TestHealthShape(t *testing.T) {
	srv := testServer(t, 10)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if out["status"] != "ok" || out["version"] != "test" {
		t.Fatalf("health = %v", out)
	}
	if _, ok := out["state_dir"]; ok {
		t.Fatal("health leaked a state path")
	}
}
