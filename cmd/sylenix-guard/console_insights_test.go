// SPDX-License-Identifier: Apache-2.0
package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ANIMANxd/sylenix-guard/internal/audit"
)

func writeConsoleAudit(t *testing.T, path string, records []audit.Record) {
	t.Helper()
	w, err := audit.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 27, 7, 0, 0, 0, time.UTC)
	for i, rec := range records {
		if rec == nil {
			rec = audit.Record{}
		}
		if _, ok := rec["ts"]; !ok {
			rec["ts"] = base.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano)
		}
		if err := w.Write(rec); err != nil {
			_ = w.Close()
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

func consolePost(t *testing.T, c *localConsole, route, body string, headers map[string]string, want int) []byte {
	t.Helper()
	r := httptest.NewRequest("POST", "http://"+c.host+route, strings.NewReader(body))
	r.Header.Set("Origin", "http://"+c.host)
	r.Header.Set("Authorization", "Bearer "+c.token)
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	c.ServeHTTP(w, r)
	if w.Code != want {
		t.Fatalf("%s: want %d got %d (%s)", route, want, w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("missing no-store or CSP on console response")
	}
	return w.Body.Bytes()
}

func insightsRequest(t *testing.T, c *localConsole, route, body string, headers map[string]string, want int) insightResult {
	t.Helper()
	base := map[string]string{"X-Explore": "insights", "X-Page": "0"}
	for k, v := range headers {
		base[k] = v
	}
	var out insightResult
	data := consolePost(t, c, route, body, base, want)
	if want == 200 {
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("insights response: %v", err)
		}
	}
	return out
}

func TestConsoleInsightsNativeHookChecks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	writeConsoleAudit(t, path, []audit.Record{
		{"event": "check", "decision": "allow", "rule": "NATIVE_SCOPED_READ", "tool": "read_file", "agent_id": "native-hermes-0123456789abcdef01234567", "session_id": "hashed-session"},
		{"event": "check", "decision": "deny", "rule": "NATIVE_EXEC", "tool": "terminal", "agent_id": "native-hermes-0123456789abcdef01234567", "session_id": "hashed-session"},
		{"event": "check", "decision": "allow", "tool": "lookup", "agent_id": "sidecar-agent", "session_id": "other"},
	})
	c := &localConsole{host: "127.0.0.1:1234", token: "private", path: path, stateDir: t.TempDir()}
	got := insightsRequest(t, c, "/follow", "", nil, 200)
	if got.Enforced.Native != 2 || got.Enforced.NativeAllowed != 1 || got.Enforced.NativeBlocked != 1 || got.Enforced.Sidecar != 1 || got.Enforced.Total != 3 {
		t.Fatalf("wrong native/sidecar counts: %+v", got.Enforced)
	}
	kinds := map[string]int{}
	for _, ev := range got.Evidence {
		kinds[ev.Kind]++
	}
	if kinds["native"] != 2 || kinds["sidecar"] != 1 {
		t.Fatalf("wrong evidence kinds: %+v", kinds)
	}
	if got.TopBlockedTools[0].Key != "terminal" || got.TopBlockedRules[0].Key != "NATIVE_EXEC" {
		t.Fatalf("native denial missing from rollups: %+v %+v", got.TopBlockedTools, got.TopBlockedRules)
	}
}

func TestConsoleInsightsMixedDecisionsPrivacyAndRoutes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	records := []audit.Record{
		{"event": "check", "decision": "allow", "tool": "lookup", "agent_id": "private-agent-a", "session_id": "private-session-a", "tainted": false, "confidential": false, "classes": []any{"read_untrusted"}, "arg_keys": []any{"private-marker"}, "server": "private-marker"},
		{"event": "check", "decision": "deny", "rule": "EGRESS_TARGET", "tool": "send_email", "agent_id": "private-agent-a", "session_id": "private-session-a", "tainted": true, "confidential": false, "approval_ref": "private-marker", "arg_keys": []any{"private-marker"}, "url": "https://private-marker.invalid/?q=private-marker", "path": "/private-marker", "content": "private-marker"},
		{"event": "allow", "tool": "read_ticket", "tainted": false, "class": "read", "arg_keys": []any{"private-marker"}, "server": "private-marker"},
		{"event": "block", "rule": "SENSITIVE_TARGET", "tool": "send_email", "agent_id": "private-agent-a", "session_id": "private-session-a", "tainted": true, "confidential": true, "class": "write", "arg_keys": []any{"private-marker"}},
		{"event": "observe", "would_block": true, "would_rule": "TAINT_SINK", "tool": "send_email", "agent_id": "private-agent-a", "session_id": "private-session-a", "tainted": true, "confidential": true, "mode": "observe", "classes": []any{"write_high_impact"}, "arg_keys": []any{"private-marker"}},
		{"event": "observe", "would_block": false, "would_rule": "", "tool": "lookup", "agent_id": "private-agent-a", "session_id": "private-session-b", "tainted": true, "confidential": false, "mode": "observe"},
		{"event": "approval_requested", "tool": "send_email", "approval_ref": "private-marker", "channel": "webhook", "agent_id": "private-agent-a", "session_id": "private-session-a", "rule": "EGRESS_TARGET"},
		{"event": "approval", "decision": "deny", "granted": false, "tool": "send_email", "approval_ref": "private-marker", "channel": "webhook"},
		{"event": "ingest", "tool": "lookup", "tainted": true, "confidential": false, "content": "private-marker"},
		{"event": "tool_pinned", "tool": "unused", "description": "private-marker"},
		{"event": "tool_listed", "tool": "unused"},
		{"event": "tool_quarantined", "tool": "unused", "detail": "private-marker"},
		{"event": "check", "decision": "allow", "rule": "APPROVAL_GRANTED", "tool": "pay", "agent_id": "private-agent-a", "session_id": "private-session-c", "tainted": true, "confidential": false, "approval_ref": "private-marker", "channel": "webhook"},
		{"event": "observe", "would_rule": "TAINT_SINK", "tool": "ambiguous", "agent_id": "private-agent-a", "session_id": "private-session-c"},
		{"event": "start"},
		{"event": "check", "decision": "deny", "rule": "TAINT_SINK", "tool": "lookup", "agent_id": "private-agent-a", "session_id": "private-session-c"},
	}
	writeConsoleAudit(t, path, records)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "audit-watch.jsonl"), mustReadFile(t, path), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &localConsole{host: "127.0.0.1:1234", token: "private", path: path, stateDir: dir}

	// Authentication and request validation apply before any insight is computed.
	r := httptest.NewRequest("POST", "http://"+c.host+"/follow", nil)
	w := httptest.NewRecorder()
	c.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("insights route allowed unauthenticated request")
	}
	for name, headers := range map[string]map[string]string{
		"outcome": {"X-Explore": "insights", "X-Page": "0", "X-Outcome": "ingest"},
		"flag":    {"X-Explore": "insights", "X-Page": "0", "X-Insight-Flag": "secret"},
		"session": {"X-Explore": "insights", "X-Page": "0", "X-Insight-Session": "private-session-a"},
		"tool":    {"X-Explore": "insights", "X-Page": "0", "X-Insight-Tool": strings.Repeat("a", 161)},
		"no-page": {"X-Explore": "insights"},
	} {
		body := consolePost(t, c, "/follow", "", headers, 400)
		if strings.Contains(string(body), "private") {
			t.Fatalf("%s: invalid insights request leaked data", name)
		}
	}

	var got insightResult
	data := consolePost(t, c, "/follow", "", map[string]string{"X-Explore": "insights", "X-Page": "0"}, 200)
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "private") || strings.Contains(string(data), "arg_keys") || strings.Contains(string(data), "approval_ref") {
		t.Fatal("insights response leaked raw identifiers or metadata")
	}
	if got.Records != 16 || got.Decisions != 8 || got.Enforced.Total != 6 || got.Enforced.Allowed != 3 || got.Enforced.Blocked != 3 ||
		got.Enforced.Sidecar != 4 || got.Enforced.SidecarAllowed != 2 || got.Enforced.SidecarBlocked != 2 ||
		got.Enforced.MCP != 2 || got.Enforced.MCPAllowed != 1 || got.Enforced.MCPBlocked != 1 ||
		got.Observe.Total != 2 || got.Observe.WouldBlock != 1 || got.Observe.WouldAllow != 1 {
		t.Fatalf("wrong decision counts: %+v", got)
	}
	if got.Coverage.Records != 16 || got.Coverage.Decisions != 8 || got.Coverage.ApprovalRequests != 1 || got.Coverage.ApprovalOutcomes != 1 ||
		got.Coverage.Ingest != 1 || got.Coverage.Discovery != 3 || got.Coverage.Other != 2 {
		t.Fatalf("wrong coverage: %+v", got.Coverage)
	}
	if got.Approvals.Requests != 1 || got.Approvals.Outcomes != 1 {
		t.Fatalf("wrong approval counts: %+v", got.Approvals)
	}
	if got.Flags.TaintRecorded != 7 || got.Flags.TaintTrue != 5 || got.Flags.ConfidentialRecorded != 6 || got.Flags.ConfidentialTrue != 2 {
		t.Fatalf("wrong recorded flags: %+v", got.Flags)
	}
	if len(got.TopBlockedTools) != 2 || got.TopBlockedTools[0].Key != "send_email" || got.TopBlockedTools[0].Count != 2 ||
		got.TopBlockedTools[1].Key != "lookup" || got.TopBlockedTools[1].Count != 1 || got.BlockedToolGroups != 2 {
		t.Fatalf("wrong blocked tools: %+v", got.TopBlockedTools)
	}
	if len(got.TopBlockedRules) != 3 || got.BlockedRuleGroups != 3 {
		t.Fatalf("wrong blocked rules: %+v", got.TopBlockedRules)
	}
	if len(got.TopWouldBlockTools) != 1 || got.TopWouldBlockTools[0].Key != "send_email" ||
		len(got.TopWouldBlockRules) != 1 || got.TopWouldBlockRules[0].Key != "TAINT_SINK" {
		t.Fatalf("wrong observe patterns: %+v %+v", got.TopWouldBlockTools, got.TopWouldBlockRules)
	}
	if len(got.RepeatedDenials) != 1 || got.RepeatedDenials[0].Session == "" || got.RepeatedDenials[0].Tool != "send_email" || got.RepeatedDenials[0].Denials != 2 {
		t.Fatalf("wrong repeated denials: %+v", got.RepeatedDenials)
	}
	if got.EvidenceTotal != 8 || len(got.Evidence) != 8 || got.EvidenceLimited || got.Limited {
		t.Fatalf("wrong evidence window: total=%d len=%d limited=%v/%v", got.EvidenceTotal, len(got.Evidence), got.EvidenceLimited, got.Limited)
	}
	seqs := map[int]bool{}
	for _, ev := range got.Evidence {
		if seqs[ev.Seq] {
			t.Fatalf("duplicate evidence event #%d", ev.Seq)
		}
		seqs[ev.Seq] = true
		if ev.Seq == 16 && (ev.TaintKnown || ev.ConfidentialKnown || ev.Tainted != nil || ev.Confidential != nil) {
			t.Fatal("unrecorded session flags were reported as booleans")
		}
		if ev.Seq == 1 && (!ev.TaintKnown || ev.Tainted == nil || *ev.Tainted) {
			t.Fatal("recorded false taint flag was lost")
		}
	}
	if got.First == "" || got.Last == "" {
		t.Fatal("missing time range")
	}

	review := insightsRequest(t, c, "/follow", "", map[string]string{"X-Outcome": "review"}, 200)
	if review.EvidenceTotal != 4 || len(review.Evidence) != 4 || review.Enforced.Blocked != 3 || review.Enforced.Total != 6 {
		t.Fatalf("review filter changed totals or wrong evidence: %+v", review)
	}
	for _, ev := range review.Evidence {
		if ev.Decision != "deny" && ev.Decision != "would block" {
			t.Fatalf("review evidence included %q", ev.Decision)
		}
	}
	filtered := insightsRequest(t, c, "/follow", "", map[string]string{
		"X-Outcome": "deny", "X-Insight-Tool": "send_email", "X-Insight-Session": got.RepeatedDenials[0].Session,
	}, 200)
	if filtered.EvidenceTotal != 2 || len(filtered.Evidence) != 2 || filtered.Enforced.Blocked != 3 {
		t.Fatalf("drill-down filter failed: %+v", filtered)
	}
	tainted := insightsRequest(t, c, "/follow", "", map[string]string{"X-Insight-Flag": "tainted"}, 200)
	if tainted.EvidenceTotal != 5 {
		t.Fatalf("tainted filter count = %d", tainted.EvidenceTotal)
	}
	conf := insightsRequest(t, c, "/follow", "", map[string]string{"X-Insight-Flag": "confidential"}, 200)
	if conf.EvidenceTotal != 2 {
		t.Fatalf("confidential filter count = %d", conf.EvidenceTotal)
	}

	// Every existing authenticated source route supports the same mode.
	raw := mustReadFile(t, path)
	if out := insightsRequest(t, c, "/verify", string(raw), nil, 200); out.Records != 16 {
		t.Fatal("/verify insights mismatch")
	}
	cw := &localConsole{host: "127.0.0.1:1234", token: "private", stateDir: dir}
	if out := insightsRequest(t, cw, "/watch", "watch", nil, 200); out.Records != 16 {
		t.Fatal("/watch insights mismatch")
	}
	example := insightsRequest(t, c, "/example", "", map[string]string{"X-Outcome": "review"}, 200)
	if example.Records != 12 || example.Enforced.Total != 7 || example.Enforced.Blocked != 2 || example.Observe.Total != 0 {
		t.Fatalf("example insights mismatch: %+v", example)
	}
	if strings.Contains(string(mustJSON(t, example)), "email@") {
		t.Fatal("example insights leaked tool arguments")
	}

	// Tampering fails closed with no partial result.
	tampered := strings.Replace(string(raw), "send_email", "send_emaiX", 1)
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	body := consolePost(t, c, "/follow", "", map[string]string{"X-Explore": "insights", "X-Page": "0"}, 422)
	if strings.Contains(string(body), "send_email") || strings.Contains(string(body), "Records") {
		t.Fatal("tampered insights returned partial data")
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestConsoleInsightsBeyondRecentWindowAndOlderDrilldown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	records := make([]audit.Record, 0, 620)
	for i := 0; i < 105; i++ {
		records = append(records, audit.Record{
			"event": "check", "decision": "deny", "rule": "TAINT_SINK", "tool": "old_tool",
			"agent_id": "old-agent", "session_id": "old-session", "tainted": true, "confidential": false,
		})
	}
	recentBlocked := 0
	for i := 0; i < 515; i++ {
		decision := "allow"
		if i%2 == 1 {
			decision = "deny"
			recentBlocked++
		}
		records = append(records, audit.Record{
			"event": "check", "decision": decision, "rule": map[string]string{"allow": "", "deny": "EGRESS_TARGET"}[decision],
			"tool": "recent_tool", "agent_id": "recent-agent", "session_id": "recent-session",
			"tainted": decision == "deny", "confidential": false,
		})
	}
	writeConsoleAudit(t, path, records)
	c := &localConsole{host: "127.0.0.1:1234", token: "private", path: path}
	got := insightsRequest(t, c, "/follow", "", map[string]string{"X-Outcome": "review"}, 200)
	if got.Records != 620 || got.Enforced.Total != 620 || got.Enforced.Blocked != 105+recentBlocked {
		t.Fatalf("insights not over complete snapshot: records=%d total=%d blocked=%d", got.Records, got.Enforced.Total, got.Enforced.Blocked)
	}
	if got.EvidenceTotal != 105+recentBlocked || len(got.Evidence) != insightMaxEvidence || !got.EvidenceLimited {
		t.Fatalf("evidence bounds wrong: total=%d len=%d limited=%v", got.EvidenceTotal, len(got.Evidence), got.EvidenceLimited)
	}
	// Drill down to the oldest event outside the 500 recent rows.
	oldSession := ""
	for _, row := range got.RepeatedDenials {
		if row.Tool == "old_tool" {
			oldSession = row.Session
		}
	}
	if oldSession == "" {
		t.Fatal("missing pseudonymous old session")
	}
	old := insightsRequest(t, c, "/follow", "", map[string]string{
		"X-Outcome": "deny", "X-Insight-Tool": "old_tool", "X-Insight-Session": oldSession,
	}, 200)
	foundOld := false
	for _, ev := range old.Evidence {
		if ev.Seq == 1 {
			foundOld = true
			break
		}
	}
	if old.EvidenceTotal != 105 || !foundOld {
		t.Fatalf("old event not reachable via evidence drill-down: total=%d found=%v", old.EvidenceTotal, foundOld)
	}
	if oldSession == "" {
		t.Fatal("missing pseudonymous session")
	}
	trace := consolePost(t, c, "/follow", "", map[string]string{"X-Explore": oldSession, "X-Page": "0", "X-Outcome": ""}, 200)
	var explorerResult struct {
		Total  int
		Events []traceRow
	}
	if err := json.Unmarshal(trace, &explorerResult); err != nil {
		t.Fatal(err)
	}
	if explorerResult.Total != 105 || len(explorerResult.Events) != 100 || explorerResult.Events[0].Seq != 1 {
		t.Fatal("session drill-down did not include the older event")
	}
}

func TestConsoleInsightsCardinalityAndTruncation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	records := make([]audit.Record, 0, 260)
	for i := 0; i < 260; i++ {
		records = append(records, audit.Record{
			"event": "check", "decision": "deny", "rule": fmt.Sprintf("RULE_%03d", i), "tool": fmt.Sprintf("tool_%03d", i),
		})
	}
	writeConsoleAudit(t, path, records)
	c := &localConsole{host: "127.0.0.1:1234", token: "private", path: path}
	got := insightsRequest(t, c, "/follow", "", nil, 200)
	if got.Enforced.Blocked != 260 || !got.ToolsLimited || !got.RulesLimited || !got.EvidenceLimited || !got.Limited {
		t.Fatalf("truncation not disclosed: %+v", got)
	}
	if got.BlockedToolGroups != 260 || len(got.TopBlockedTools) != insightMaxTools ||
		got.BlockedRuleGroups != 260 || len(got.TopBlockedRules) != insightMaxRules {
		t.Fatalf("cardinality bounds wrong: tools=%d/%d rules=%d/%d", len(got.TopBlockedTools), insightMaxTools, len(got.TopBlockedRules), insightMaxRules)
	}
	if got.EvidenceTotal != 260 || len(got.Evidence) != insightMaxEvidence ||
		got.Limits.Tools != insightMaxTools || got.Limits.Rules != insightMaxRules || got.Limits.Evidence != insightMaxEvidence {
		t.Fatal("evidence bounds or limits mismatch")
	}
	// The latest matching event is first even after the ring wraps.
	if got.Evidence[0].Seq != 260 {
		t.Fatalf("latest evidence = %d", got.Evidence[0].Seq)
	}
}

func TestConsoleInsightsEmptyWaitingAndNoDecisions(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.jsonl")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c := &localConsole{host: "127.0.0.1:1234", token: "private", path: empty, stateDir: dir}
	body := consolePost(t, c, "/follow", "", map[string]string{"X-Explore": "insights", "X-Page": "0"}, 422)
	if strings.Contains(string(body), "Records") || strings.Contains(string(body), "Enforced") {
		t.Fatal("empty audit returned zero metrics")
	}
	watchConsole := &localConsole{host: "127.0.0.1:1234", token: "private", stateDir: dir}
	waiting := consolePost(t, watchConsole, "/watch", "missing", map[string]string{"X-Explore": "insights", "X-Page": "0"}, 200)
	if !strings.Contains(string(waiting), `"waiting":true`) {
		t.Fatal("missing watched audit should stay in waiting state")
	}

	noDecisions := filepath.Join(dir, "nodes.jsonl")
	writeConsoleAudit(t, noDecisions, []audit.Record{
		{"event": "ingest", "tool": "read", "agent_id": "a", "session_id": "s"},
		{"event": "tool_pinned", "tool": "read"},
		{"event": "start"},
	})
	c.path = noDecisions
	got := insightsRequest(t, c, "/follow", "", nil, 200)
	if got.Records != 3 || got.Decisions != 0 || got.Enforced.Total != 0 || got.Observe.Total != 0 || got.EvidenceTotal != 0 || len(got.Evidence) != 0 {
		t.Fatalf("no-decision source misreported: %+v", got)
	}
	if got.Coverage.Ingest != 1 || got.Coverage.Discovery != 1 || got.Coverage.Other != 1 {
		t.Fatalf("coverage mismatch: %+v", got.Coverage)
	}
}
