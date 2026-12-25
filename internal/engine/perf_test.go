// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProtectedLeafResolution(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	for _, name := range []string{"C-123", "id_04", "Makefile", "AGENTS.md", ".ssh", "nested/item", "NUL", "not a path"} {
		for _, dirs := range [][]string{nil, {root}} {
			canonical, ok := canonicalPath(name)
			if !ok {
				canonical = filepath.Clean(filepath.FromSlash(name))
			}
			if protectedTargetPathWithDirs(name, dirs) != protectedCanonicalPathWithDirs(canonical, dirs) {
				t.Errorf("classification differs from full resolution for %q", name)
			}
		}
	}
	if err := os.Mkdir(".ssh", 0700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(".ssh")
	if !protectedTargetPathWithDirs("C-123", nil) {
		t.Fatal("missing leaf must inherit protected parent")
	}
	if !ScanArgs(map[string]any{"customer_id": "C-123"}, nil, nil).Sensitive {
		t.Fatal("ordinary argument under a credential directory must be sensitive")
	}
}

func TestLeafBecomesProtectedLink(t *testing.T) {
	t.Chdir(t.TempDir())
	if protectedTargetPathWithDirs("synthetic", nil) {
		t.Fatal("unexpected protected temporary directory")
	}
	if err := os.WriteFile("AGENTS.md", nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("AGENTS.md", "synthetic"); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if !protectedTargetPathWithDirs("synthetic", nil) {
		t.Fatal("new symlink to protected target was missed")
	}
}

func TestPatternNormalization(t *testing.T) {
	for _, value := range []string{"docs/.EnV.local", "folder\\ID.KEy", "a/Ba\u200bnk/FILE.csv/"} {
		if !isSensitivePathWithPatterns(value, []string{"BANK/*.CSV"}) {
			t.Error("sensitive pattern lost during normalization")
		}
	}
}

func BenchmarkCustomerRead(b *testing.B) {
	e := New(Config{Tools: map[string]ToolConfig{"get_customer": {Class: ReadSensitive}},
		SensitivePaths: []string{".env*", ".ssh", ".aws/credentials", "*.kdbx"}}, nil)
	req := Request{AgentID: "bench", SessionID: "session", Tool: "get_customer",
		Arguments: map[string]any{"customer_id": "synthetic"}}
	if _, err := e.Ingest(Result{AgentID: req.AgentID, SessionID: req.SessionID}); err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		d, err := e.Check(req)
		if err != nil || d.Outcome != Allow || !d.Confidential {
			b.Fatal("unexpected customer decision")
		}
	}
}
