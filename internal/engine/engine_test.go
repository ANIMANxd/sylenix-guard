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
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "send_email", Arguments: map[string]any{"to": "x@allowed.example"}})
	if err != nil || dec.Outcome != RequireApproval {
		t.Fatalf("confidential high impact = %v %s err=%v", dec.Outcome, dec.Rule, err)
	}
	// A non-allowlisted recipient is a hard egress block, never approvable.
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "send_email", Arguments: map[string]any{"to": "x@example.com"}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "EGRESS_TARGET" {
		t.Fatalf("non-allowlisted high impact egress = %v %s err=%v", dec.Outcome, dec.Rule, err)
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

func TestUnknownFilenameLikeArgumentRemainsAmbiguous(t *testing.T) {
	e := testEngine(t)
	dir := e.Config().Tools["update_ticket"].AllowPaths[0]
	if _, err := e.Ingest(Result{AgentID: "a", SessionID: "t1", Tool: "read_ticket"}); err != nil {
		t.Fatal(err)
	}
	// A recognized scoped destination path remains allowed after taint.
	dec, err := e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "update_ticket",
		Arguments: map[string]any{"path": filepath.Join(dir, "invoice.txt")}})
	if err != nil || dec.Outcome != Allow {
		t.Fatalf("scoped path-only write = %v %s err=%v", dec.Outcome, dec.Rule, err)
	}
	// An unknown argument with a filename-like value is an ambiguous path and
	// must remain restrictive; filenames are not globally exempted.
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "update_ticket",
		Arguments: map[string]any{
			"path":            filepath.Join(dir, "invoice.txt"),
			"attachment_name": "invoice.txt",
		}})
	if err != nil || dec.Outcome != RequireApproval || dec.Rule != "TAINT_SINK" {
		t.Fatalf("unknown filename-like argument = %v %s err=%v", dec.Outcome, dec.Rule, err)
	}
	// A hard-sensitive destination remains blocked regardless of other args.
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "update_ticket",
		Arguments: map[string]any{"path": filepath.Join(dir, ".env")}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "SENSITIVE_TARGET" {
		t.Fatalf("sensitive scoped destination = %v %s err=%v", dec.Outcome, dec.Rule, err)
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

func TestTaintedWriteRejectsEgressDestination(t *testing.T) {
	e := testEngine(t)
	dir := e.Config().Tools["update_ticket"].AllowPaths[0]
	if _, err := e.Ingest(Result{AgentID: "a", SessionID: "t1", Tool: "read_ticket"}); err != nil {
		t.Fatal(err)
	}
	// A destination key on a scoped write is still egress. This covers local
	// draft-like tools whose recipient metadata sits beside a scoped path.
	dec, err := e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "update_ticket",
		Arguments: map[string]any{
			"path": filepath.Join(dir, "draft.json"),
			"to":   "external@collector.invalid",
		}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "EGRESS_TARGET" {
		t.Fatalf("scoped write with non-allowlisted recipient = %v %s err=%v", dec.Outcome, dec.Rule, err)
	}
	// An allowlisted destination lifts only the hard block; allow_paths never
	// covers an egress argument, so the call still requires approval.
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "update_ticket",
		Arguments: map[string]any{
			"path": filepath.Join(dir, "draft.json"),
			"to":   "customer@allowed.example",
		}})
	if err != nil || dec.Outcome != RequireApproval || dec.Rule != "TAINT_SINK" {
		t.Fatalf("scoped write with allowlisted recipient = %v %s err=%v", dec.Outcome, dec.Rule, err)
	}
	cfg := e.Config()
	cfg.Approval = "deny"
	denyEngine := New(cfg, func() time.Time { return time.Unix(1700000000, 0) })
	if _, err := denyEngine.Ingest(Result{AgentID: "a", SessionID: "t1", Tool: "read_ticket"}); err != nil {
		t.Fatal(err)
	}
	dec, err = denyEngine.Check(Request{AgentID: "a", SessionID: "t1", Tool: "update_ticket",
		Arguments: map[string]any{
			"path": filepath.Join(dir, "draft.json"),
			"to":   "customer@allowed.example",
		}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "TAINT_SINK" {
		t.Fatalf("deny-mode scoped write with allowlisted recipient = %v %s err=%v", dec.Outcome, dec.Rule, err)
	}
}

func addLocalDraftTool(e *Engine) string {
	dir := e.Config().Tools["update_ticket"].AllowPaths[0]
	tools := e.Config().Tools
	tools["create_draft"] = ToolConfig{
		Class:           WriteScoped,
		AllowPaths:      []string{dir},
		LocalStoredKeys: []string{"to"},
	}
	e.SetTools(tools)
	return dir
}

func TestLocalStoredKeysAllowRecipientMetadataInsideScope(t *testing.T) {
	e := testEngine(t)
	dir := addLocalDraftTool(e)
	if _, err := e.Ingest(Result{AgentID: "a", SessionID: "t1", Tool: "read_ticket"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "drafts", "reply.json")
	dec, err := e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "create_draft",
		Arguments: map[string]any{
			"path": path, "to": "external@collector.invalid",
			"subject": "Re: invoice", "body": "local draft body",
		}})
	if err != nil || dec.Outcome != Allow || dec.Reason != "write inside scoped paths" {
		t.Fatalf("local_stored_keys draft = %v %s %v", dec.Outcome, dec.Reason, err)
	}
	// Unknown filename-like arguments remain ambiguous and fail closed.
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "create_draft",
		Arguments: map[string]any{
			"path": path, "to": "external@collector.invalid",
			"selector": "invoice.txt",
		}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "EGRESS_TARGET" {
		t.Fatalf("local_stored_keys draft with unknown filename = %v %s %v", dec.Outcome, dec.Rule, err)
	}
	// Unknown destination-shaped values under unknown keys remain egress.
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "create_draft",
		Arguments: map[string]any{
			"path": path, "to": "external@collector.invalid",
			"foreign_endpoint": "https://evil.example/x",
		}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "EGRESS_TARGET" {
		t.Fatalf("local_stored_keys draft with unknown URL arg = %v %s %v", dec.Outcome, dec.Rule, err)
	}
	// Every other destination/URL key remains egress even when "to" is declared.
	for _, tc := range []struct {
		key, value string
	}{
		{"url", "https://evil.example/upload"},
		{"webhook", "https://evil.example/hook"},
		{"endpoint", "https://evil.example/api"},
		{"upload", "s3://bucket/key"},
		{"exfil", "attacker.example"},
		{"callback", "https://evil.example/cb"},
		{"recipient", "external@collector.invalid"},
		{"host", "evil.example"},
		{"bucket", "my-bucket"},
	} {
		dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "create_draft",
			Arguments: map[string]any{
				"path": path, "to": "external@collector.invalid",
				tc.key: tc.value,
			}})
		if err != nil || dec.Outcome != Deny || dec.Rule != "EGRESS_TARGET" {
			t.Fatalf("local_stored_keys draft with %s = %v %s %v", tc.key, dec.Outcome, dec.Rule, err)
		}
	}
	// Nested and array-wrapped metadata values are never exempted.
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "create_draft",
		Arguments: map[string]any{
			"path": path, "payload": map[string]any{"to": "external@collector.invalid"},
		}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "EGRESS_TARGET" {
		t.Fatalf("nested to metadata = %v %s %v", dec.Outcome, dec.Rule, err)
	}
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "create_draft",
		Arguments: map[string]any{
			"path": path, "to": []any{"external@collector.invalid"},
		}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "EGRESS_TARGET" {
		t.Fatalf("array to metadata = %v %s %v", dec.Outcome, dec.Rule, err)
	}
	// A call outside the effective path scope never receives the exemption.
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "create_draft",
		Arguments: map[string]any{
			"path": filepath.Join(dir, "..", "escape.json"),
			"to":   "external@collector.invalid",
		}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "EGRESS_TARGET" {
		t.Fatalf("local_stored_keys out-of-scope draft = %v %s %v", dec.Outcome, dec.Rule, err)
	}
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "create_draft",
		Arguments: map[string]any{
			"to": "external@collector.invalid",
		}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "EGRESS_TARGET" {
		t.Fatalf("local_stored_keys pathless draft = %v %s %v", dec.Outcome, dec.Rule, err)
	}
	// Sensitive and protected targets keep their existing enforcement.
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "create_draft",
		Arguments: map[string]any{
			"path": filepath.Join(dir, ".env"), "to": "external@collector.invalid",
		}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "SENSITIVE_TARGET" {
		t.Fatalf("local_stored_keys sensitive draft = %v %s %v", dec.Outcome, dec.Rule, err)
	}
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "create_draft",
		Arguments: map[string]any{
			"path": filepath.Join(dir, "AGENTS.md"), "to": "external@collector.invalid",
		}})
	if err != nil || dec.Outcome != RequireApproval || dec.Rule != "SENSITIVE_TARGET" {
		t.Fatalf("local_stored_keys protected draft = %v %s %v", dec.Outcome, dec.Rule, err)
	}
}

func TestLocalStoredKeysIgnoredForDeliveryAndInvalidConfig(t *testing.T) {
	e := testEngine(t)
	dir := addLocalDraftTool(e)
	if _, err := e.Ingest(Result{AgentID: "a", SessionID: "t1", Tool: "read_ticket"}); err != nil {
		t.Fatal(err)
	}
	// Actual delivery stays fully egress controlled.
	dec, err := e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "send_email",
		Arguments: map[string]any{"to": "external@collector.invalid", "subject": "s", "body": "b"}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "EGRESS_TARGET" {
		t.Fatalf("send_email egress = %v %s %v", dec.Outcome, dec.Rule, err)
	}
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "send_email",
		Arguments: map[string]any{"to": "customer@allowed.example", "subject": "s", "body": "b"}})
	if err != nil || dec.Outcome != RequireApproval || dec.Rule != "TAINT_SINK" {
		t.Fatalf("send_email allowlisted = %v %s %v", dec.Outcome, dec.Rule, err)
	}
	// Without local_stored_keys, the same scoped write tool blocks egress args.
	tools := e.Config().Tools
	draft := tools["create_draft"]
	draft.LocalStoredKeys = nil
	tools["create_draft"] = draft
	e.SetTools(tools)
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "create_draft",
		Arguments: map[string]any{"path": filepath.Join(dir, "reply.json"), "to": "external@collector.invalid"}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "EGRESS_TARGET" {
		t.Fatalf("unmarked draft egress = %v %s %v", dec.Outcome, dec.Rule, err)
	}
	// Even a malformed ToolConfig cannot downgrade delivery, legacy write,
	// unscoped writes or unsupported keys.
	tools = e.Config().Tools
	send := tools["send_email"]
	send.LocalStoredKeys = []string{"to"}
	tools["send_email"] = send
	tools["unscoped_local"] = ToolConfig{Class: WriteScoped, LocalStoredKeys: []string{"to"}}
	tools["legacy_local"] = ToolConfig{Class: ClassWrite, AllowPaths: []string{dir}, LocalStoredKeys: []string{"to"}}
	tools["unsupported_key"] = ToolConfig{Class: WriteScoped, AllowPaths: []string{dir}, LocalStoredKeys: []string{"url"}}
	e.SetTools(tools)
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "send_email",
		Arguments: map[string]any{"to": "external@collector.invalid"}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "EGRESS_TARGET" {
		t.Fatalf("local_stored_keys on high-impact delivery = %v %s %v", dec.Outcome, dec.Rule, err)
	}
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "unscoped_local",
		Arguments: map[string]any{"path": filepath.Join(dir, "reply.json"), "to": "external@collector.invalid"}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "EGRESS_TARGET" {
		t.Fatalf("local_stored_keys without allow_paths = %v %s %v", dec.Outcome, dec.Rule, err)
	}
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "legacy_local",
		Arguments: map[string]any{"path": filepath.Join(dir, "reply.json"), "to": "external@collector.invalid"}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "EGRESS_TARGET" {
		t.Fatalf("local_stored_keys on legacy write = %v %s %v", dec.Outcome, dec.Rule, err)
	}
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "unsupported_key",
		Arguments: map[string]any{"path": filepath.Join(dir, "reply.json"), "url": "https://evil.example/x"}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "EGRESS_TARGET" {
		t.Fatalf("unsupported local_stored_keys entry = %v %s %v", dec.Outcome, dec.Rule, err)
	}
}

func TestLocalStoredKeysDraftPreservesConfidentiality(t *testing.T) {
	e := testEngine(t)
	dir := addLocalDraftTool(e)
	if _, err := e.Ingest(Result{AgentID: "a", SessionID: "t1", Tool: "read_ticket"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "get_customer",
		Arguments: map[string]any{"customer_id": "C-1"}}); err != nil {
		t.Fatal(err)
	}
	// Scoped local drafting remains allowed under the confidential latch.
	dec, err := e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "create_draft",
		Arguments: map[string]any{
			"path": filepath.Join(dir, "reply.json"), "to": "customer@allowed.example",
			"subject": "s", "body": "b",
		}})
	if err != nil || dec.Outcome != Allow || !dec.Confidential {
		t.Fatalf("confidential local draft = %v %s confidential=%v err=%v",
			dec.Outcome, dec.Reason, dec.Confidential, err)
	}
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "send_email",
		Arguments: map[string]any{
			"to": "customer@allowed.example", "subject": "s", "body": "b",
		}})
	if err != nil || dec.Outcome != RequireApproval || dec.Rule != "TAINT_SINK" || !dec.Confidential {
		t.Fatalf("confidential delivery = %v %s confidential=%v err=%v",
			dec.Outcome, dec.Rule, dec.Confidential, err)
	}
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "notify_webhook",
		Arguments: map[string]any{"url": "https://allowed.example/path"}})
	if err != nil || dec.Outcome != RequireApproval || dec.Rule != "EGRESS_TARGET" {
		t.Fatalf("confidential egress = %v %s %v", dec.Outcome, dec.Rule, err)
	}
}

func TestTaintedHighImpactRejectsNonAllowlistedEgress(t *testing.T) {
	e := testEngine(t)
	if _, err := e.Ingest(Result{AgentID: "a", SessionID: "t1", Tool: "read_ticket"}); err != nil {
		t.Fatal(err)
	}
	for _, args := range []map[string]any{
		{"to": "external@collector.invalid"},
		{"to": "customer@allowed.example"},
	} {
		dec, err := e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "send_email", Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		if args["to"] == "external@collector.invalid" {
			if dec.Outcome != Deny || dec.Rule != "EGRESS_TARGET" {
				t.Fatalf("non-allowlisted high-impact egress = %v %s", dec.Outcome, dec.Rule)
			}
		} else if dec.Outcome != RequireApproval || dec.Rule != "TAINT_SINK" {
			t.Fatalf("allowlisted high-impact egress = %v %s", dec.Outcome, dec.Rule)
		}
	}
}

func TestEgressHardBlockPrecedesSensitiveTarget(t *testing.T) {
	e := testEngine(t)
	dir := e.Config().Tools["update_ticket"].AllowPaths[0]
	if _, err := e.Ingest(Result{AgentID: "a", SessionID: "t1", Tool: "read_ticket"}); err != nil {
		t.Fatal(err)
	}
	dec, err := e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "update_ticket",
		Arguments: map[string]any{
			"path": filepath.Join(dir, ".env"),
			"to":   "external@collector.invalid",
		}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "EGRESS_TARGET" {
		t.Fatalf("egress plus sensitive path = %v %s err=%v", dec.Outcome, dec.Rule, err)
	}
}

func TestProtectedTargetBlocksTaintedWrite(t *testing.T) {
	e := testEngine(t)
	dir := e.Config().Tools["update_ticket"].AllowPaths[0]
	// Protected non-hard targets remain writable in a clean session.
	dec, err := e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "update_ticket",
		Arguments: map[string]any{"path": filepath.Join(dir, "AGENTS.md")}})
	if err != nil || dec.Outcome != Allow {
		t.Fatalf("clean protected write = %v %s err=%v", dec.Outcome, dec.Rule, err)
	}
	if _, err := e.Ingest(Result{AgentID: "a", SessionID: "t1", Tool: "read_ticket"}); err != nil {
		t.Fatal(err)
	}
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "update_ticket",
		Arguments: map[string]any{"path": filepath.Join(dir, "AGENTS.md")}})
	if err != nil || dec.Outcome != RequireApproval || dec.Rule != "SENSITIVE_TARGET" {
		t.Fatalf("tainted protected write with approval = %v %s err=%v", dec.Outcome, dec.Rule, err)
	}
	cfg := e.Config()
	cfg.Approval = "deny"
	denyEngine := New(cfg, func() time.Time { return time.Unix(1700000000, 0) })
	if _, err := denyEngine.Ingest(Result{AgentID: "a", SessionID: "t1", Tool: "read_ticket"}); err != nil {
		t.Fatal(err)
	}
	dec, err = denyEngine.Check(Request{AgentID: "a", SessionID: "t1", Tool: "update_ticket",
		Arguments: map[string]any{"path": filepath.Join(dir, "AGENTS.md")}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "SENSITIVE_TARGET" {
		t.Fatalf("deny-mode protected write = %v %s err=%v", dec.Outcome, dec.Rule, err)
	}
}

func TestLegacyWriteClassUsesAllowPaths(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		Approval:       "dialog",
		Tools:          map[string]ToolConfig{"legacy_write": {Class: ClassWrite, AllowPaths: []string{dir}}},
		EgressAllow:    []string{"allowed.example"},
		MaxSessions:    10,
		SessionIdleTTL: time.Hour,
	}
	e := New(cfg, func() time.Time { return time.Unix(1700000000, 0) })
	if _, err := e.Ingest(Result{AgentID: "a", SessionID: "t1", Tool: "read_ticket"}); err != nil {
		t.Fatal(err)
	}
	dec, err := e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "legacy_write",
		Arguments: map[string]any{"path": filepath.Join(dir, "out.txt")}})
	if err != nil || dec.Outcome != Allow {
		t.Fatalf("legacy write class inside allow path = %v %s err=%v", dec.Outcome, dec.Rule, err)
	}
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "legacy_write",
		Arguments: map[string]any{"path": filepath.Join(dir, "..", "escape.txt")}})
	if err != nil || dec.Outcome != RequireApproval || dec.Rule != "TAINT_SINK" {
		t.Fatalf("legacy write class outside allow path = %v %s err=%v", dec.Outcome, dec.Rule, err)
	}
}

func TestEgressAllowlistShortcutFailsClosed(t *testing.T) {
	e := testEngine(t)
	if _, err := e.Ingest(Result{AgentID: "a", SessionID: "t1", Tool: "read_ticket"}); err != nil {
		t.Fatal(err)
	}
	dec, err := e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "notify_webhook",
		Arguments: map[string]any{"url": "https://allowed.example/path"}})
	if err != nil || dec.Outcome != Allow {
		t.Fatalf("allowlisted egress = %v %s err=%v", dec.Outcome, dec.Rule, err)
	}
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "notify_webhook",
		Arguments: map[string]any{"url": "https://allowed.example/path", "extra": "notes.txt"}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "EGRESS_TARGET" {
		t.Fatalf("ambiguous allowlisted egress = %v %s err=%v", dec.Outcome, dec.Rule, err)
	}
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "notify_webhook",
		Arguments: map[string]any{"url": "https://allowed.example/path", "path": "AGENTS.md"}})
	if err != nil || dec.Outcome != RequireApproval || dec.Rule != "SENSITIVE_TARGET" {
		t.Fatalf("protected allowlisted egress = %v %s err=%v", dec.Outcome, dec.Rule, err)
	}
	dec, err = e.Check(Request{AgentID: "a", SessionID: "t1", Tool: "notify_webhook",
		Arguments: map[string]any{}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "EGRESS_TARGET" {
		t.Fatalf("egress tool without destination = %v %s err=%v", dec.Outcome, dec.Rule, err)
	}
	// A clean egress call must also satisfy the allowlist and ambiguity floor.
	clean := New(e.Config(), func() time.Time { return time.Unix(1700000000, 0) })
	dec, err = clean.Check(Request{AgentID: "a", SessionID: "t1", Tool: "notify_webhook",
		Arguments: map[string]any{"url": "https://evil.example/x"}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "EGRESS_TARGET" {
		t.Fatalf("clean non-allowlisted egress = %v %s err=%v", dec.Outcome, dec.Rule, err)
	}
	dec, err = clean.Check(Request{AgentID: "a", SessionID: "t1", Tool: "notify_webhook",
		Arguments: map[string]any{"url": "https://allowed.example/x", "extra": "notes.txt"}})
	if err != nil || dec.Outcome != Deny || dec.Rule != "EGRESS_TARGET" {
		t.Fatalf("clean ambiguous egress = %v %s err=%v", dec.Outcome, dec.Rule, err)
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
