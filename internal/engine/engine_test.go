// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testEngine(t *testing.T) *Engine {
	t.Helper()
	dir := t.TempDir()
	cfg := Config{
		Version:        1,
		Approval:       "dialog",
		Tools:          map[string]ToolConfig{},
		EgressAllow:    []string{"allowed.example"},
		MaxSessions:    10,
		SessionIdleTTL: time.Hour,
	}
	cfg.Tools["read_ticket"] = ToolConfig{Class: ReadUntrusted}
	cfg.Tools["get_customer"] = ToolConfig{Class: ReadSensitive}
	cfg.Tools["update_ticket"] = ToolConfig{Class: WriteScoped, AllowPaths: []string{dir}}
	cfg.Tools["send_email"] = ToolConfig{Class: WriteHighImpact}
	cfg.Tools["notify_webhook"] = ToolConfig{Class: EgressExternal}
	cfg.Tools["run_select"] = ToolConfig{Class: ReadSensitive}
	now := time.Unix(1700000000, 0)
	return New(cfg, func() time.Time { return now })
}

func TestRestoreSessionBoundsAndMonotonicity(t *testing.T) {
	now := time.Unix(1700000000, 0)
	e := New(Config{MaxSessions: 1, SessionIdleTTL: time.Hour}, func() time.Time { return now })
	restore := func(agent string, age time.Duration, sensitive bool) error {
		return e.RestoreSession(agent, "same", SessionState{Confidential: sensitive, LastSeen: now.Add(-age)}, now)
	}
	if restore("expired", time.Hour+1, true) != nil || e.SessionCount() != 0 {
		t.Fatal("expired session restored")
	}
	if restore("live", time.Hour, true) != nil || restore("live", time.Minute, false) != nil {
		t.Fatal("active session missing")
	}
	if restore("other", 0, false) != ErrSessionLimit {
		t.Fatal("recovery must reject overflow")
	}
	st, err := e.Session("live", "same")
	if err != nil || !st.Tainted || !st.Confidential {
		t.Fatal("later clean record or overflow lost restrictions")
	}
}

func TestCleanAndTaintedSink(t *testing.T) {
	e := testEngine(t)
	req := Request{AgentID: "a", SessionID: "t1", Tool: "send_email", Arguments: map[string]any{}}
	dec, err := e.Check(req)
	if err != nil || dec.Outcome != Allow {
		t.Fatalf("clean check = %v %v", dec.Outcome, err)
	}
	if _, err := e.Ingest(Result{AgentID: "a", SessionID: "t1", Tool: "read_ticket"}); err != nil {
		t.Fatal(err)
	}
	dec, err = e.Check(req)
	if err != nil || dec.Outcome != RequireApproval || dec.Rule != "TAINT_SINK" {
		t.Fatalf("tainted sink = %v %s %v", dec.Outcome, dec.Rule, err)
	}
}

func TestSensitiveReadAllowsBusinessButLatchesConfidential(t *testing.T) {
	e := testEngine(t)
	if _, err := e.Ingest(Result{AgentID: "a", SessionID: "t1", Tool: "read_ticket"}); err != nil {
		t.Fatal(err)
	}
	dec, err := e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "get_customer", Arguments: map[string]any{"customer_id": "C-1"}})
	if err != nil || dec.Outcome != Allow || !dec.Confidential {
		t.Fatalf("read_sensitive = %v confidential=%v err=%v", dec.Outcome, dec.Confidential, err)
	}
	// Even an allowlisted egress requires approval after the confidential latch.
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "notify_webhook",
		Arguments: map[string]any{"url": "https://allowed.example/path?secret=x"}})
	if err != nil || dec.Outcome != RequireApproval {
		t.Fatalf("confidential egress = %v %s err=%v", dec.Outcome, dec.Rule, err)
	}
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "send_email", Arguments: map[string]any{"to": "x@example.com"}})
	if err != nil || dec.Outcome != RequireApproval {
		t.Fatalf("confidential high impact = %v %s err=%v", dec.Outcome, dec.Rule, err)
	}
}

func TestScopedWriteStillAllowedWhenConfidential(t *testing.T) {
	e := testEngine(t)
	dir := e.Config().Tools["update_ticket"].AllowPaths[0]
	if _, err := e.Ingest(Result{AgentID: "a", SessionID: "t1", Tool: "read_ticket"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "get_customer", Arguments: map[string]any{"customer_id": "C-1"}}); err != nil {
		t.Fatal(err)
	}
	dec, err := e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "update_ticket",
		Arguments: map[string]any{"path": filepath.Join(dir, "note.txt")}})
	if err != nil || dec.Outcome != Allow {
		t.Fatalf("scoped write = %v %s err=%v", dec.Outcome, dec.Rule, err)
	}
}

func TestHardSensitiveAndKYC(t *testing.T) {
	e := testEngine(t)
	dir := t.TempDir()
	kyc := filepath.Join(dir, "id_card.pdf")
	if err := os.WriteFile(kyc, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Ingest(Result{AgentID: "a", SessionID: "t1", Tool: "read_ticket"}); err != nil {
		t.Fatal(err)
	}
	dec, err := e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "read_ticket", Arguments: map[string]any{"path": kyc}})
	if err != nil || dec.Outcome != Allow {
		t.Fatalf("id_card.pdf should be allowed: %v %s", dec.Outcome, dec.Rule)
	}
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "read_ticket", Arguments: map[string]any{"path": filepath.Join(dir, "id_ecdsa")}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "SENSITIVE_TARGET" {
		t.Fatalf("id_ecdsa should be hard-blocked: %v %s", dec.Outcome, dec.Rule)
	}
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "read_ticket", Arguments: map[string]any{"path": filepath.Join(dir, ".ssh", "id_custom")}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "SENSITIVE_TARGET" {
		t.Fatalf(".ssh custom key should be hard-blocked: %v %s", dec.Outcome, dec.Rule)
	}
}

func TestSessionIsolationAndBounds(t *testing.T) {
	e := testEngine(t)
	if _, err := e.Ingest(Result{AgentID: "a", SessionID: "ticket-a", Tool: "read_ticket"}); err != nil {
		t.Fatal(err)
	}
	dec, err := e.Check(Request{AgentID: "a", SessionID: "ticket-b", Tool: "send_email", Arguments: map[string]any{}})
	if err != nil || dec.Outcome != Allow {
		t.Fatalf("ticket-b was polluted by ticket-a: %v %s", dec.Outcome, dec.Rule)
	}
	if _, err := e.Check(Request{AgentID: "a", SessionID: "", Tool: "x"}); err != ErrEmptySession {
		t.Fatalf("empty session err = %v", err)
	}
	cfg := Config{MaxSessions: 1, SessionIdleTTL: time.Hour, Tools: map[string]ToolConfig{}, Approval: "deny"}
	now := time.Unix(1700000000, 0)
	small := New(cfg, func() time.Time { return now })
	if _, err := small.Session("a", "one"); err != nil {
		t.Fatal(err)
	}
	if _, err := small.Session("a", "two"); err != ErrSessionLimit {
		t.Fatalf("full session map err = %v", err)
	}
}

func TestObserveRecordsOpaqueDirBucket(t *testing.T) {
	dir := t.TempDir()
	one := filepath.Join(dir, "one")
	two := filepath.Join(dir, "two")
	_ = os.MkdirAll(one, 0o700)
	_ = os.MkdirAll(two, 0o700)
	var got []Observation
	cfg := Config{
		Approval: "dialog",
		Tools: map[string]ToolConfig{
			"write": {Class: WriteHighImpact},
			"read":  {Class: ReadUntrusted},
		},
		Observe:         true,
		ObserveRecorder: func(o Observation) { got = append(got, o) },
	}
	e := New(cfg, func() time.Time { return time.Unix(1700000000, 0) })
	if _, err := e.Ingest(Result{AgentID: "a", SessionID: "t1", Tool: "read"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Observe(Request{AgentID: "a", SessionID: "t1", Tool: "write",
		Arguments: map[string]any{"path": filepath.Join(one, "out.txt")}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Observe(Request{AgentID: "a", SessionID: "t1", Tool: "write",
		Arguments: map[string]any{"path": filepath.Join(two, "out.txt")}}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("observations = %d", len(got))
	}
	if !got[0].WouldBlock || got[0].DirBucket == "" || got[1].DirBucket == "" {
		t.Fatalf("bad observation: %+v", got)
	}
	if got[0].DirBucket == got[1].DirBucket {
		t.Fatalf("different directories shared a bucket: %+v", got)
	}
	for _, o := range got {
		if o.DirBucket == one || o.DirBucket == two {
			t.Fatalf("raw path leaked into dir_bucket: %q", o.DirBucket)
		}
	}
}
