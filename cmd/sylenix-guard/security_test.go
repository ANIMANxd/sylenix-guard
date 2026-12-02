// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestHardCredentialPathShapes(t *testing.T) {
	shapes := []string{
		"/home/u/.aws/credentials",
		`C:\Users\u\.aws\credentials`,
		"/home/u/.git-credentials",
		"/home/u/.docker/config.json",
		"/home/u/.kube/config",
		"/home/u/.pgpass",
		"/home/u/.config/gh/hosts.yml",
		"/home/u/.gnupg/pubring.kbx",
		"/home/u/terraform.tfstate",
		"/home/u/service-account.json",
		"/home/u/credentials.json",
		"/home/u/secrets.yaml",
		"/home/u/vault.kdbx",
		"/home/u/.ssh/authorized_keys",
		"/home/u/.ssh/id_custom",
		"/home/u/id_ecdsa",
		"/home/u/id_sk_ed25519",
	}
	for _, p := range shapes {
		if !isHardCredentialPath(p) {
			t.Errorf("isHardCredentialPath(%q) = false, want true", p)
		}
	}
}

func TestHardCredentialPathAllowsOrdinaryNames(t *testing.T) {
	ordinary := []string{
		"/home/u/docs/credentials-guide.md",
		"/home/u/src/idea.go",
		"/home/u/notes/secrets.yaml.md",
		"/home/u/id_ed25519.pub",
		"/home/u/id_card.pdf",
		"/home/u/kyc/id_front.jpg",
	}
	for _, p := range ordinary {
		if isHardCredentialPath(p) {
			t.Errorf("isHardCredentialPath(%q) = true, want false", p)
		}
	}
	if isHardSensitivePath("/home/u/id_card.pdf", nil) {
		t.Error("id_card.pdf must not be hard-sensitive")
	}
	if !isHardSensitivePath("/home/u/.ssh/id_custom", nil) {
		t.Error(".ssh/id_custom must be hard-sensitive")
	}
	if !isHardSensitivePath("/home/u/id_ecdsa", nil) {
		t.Error("id_ecdsa must be hard-sensitive")
	}
}

func TestDuplicateKeyReplyID(t *testing.T) {
	parse := func(s string) frame {
		t.Helper()
		var f frame
		if err := json.Unmarshal([]byte(s), &f); err != nil {
			t.Fatalf("bad fixture: %v", err)
		}
		return f
	}
	clean := `{"jsonrpc":"2.0","id":4242,"method":"tools/call","params":{"name":"a","name":"b"}}`
	if got := string(duplicateKeyReplyID([]byte(clean), parse(clean))); got != "4242" {
		t.Errorf("clean id = %s, want 4242", got)
	}
	dupID := `{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/call","params":{}}`
	if got := duplicateKeyReplyID([]byte(dupID), parse(dupID)); got != nil {
		t.Errorf("duplicate id = %s, want nil", got)
	}
	foldID := `{"jsonrpc":"2.0","id":1,"ID":2,"method":"tools/call","params":{}}`
	if got := duplicateKeyReplyID([]byte(foldID), parse(foldID)); got != nil {
		t.Errorf("case-variant id = %s, want nil", got)
	}
	noID := `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"a","name":"b"}}`
	if got := duplicateKeyReplyID([]byte(noID), parse(noID)); got != nil {
		t.Errorf("missing id = %s, want nil", got)
	}
	objectID := `{"jsonrpc":"2.0","id":{"x":1},"method":"tools/call","params":{"name":"a","name":"b"}}`
	if got := duplicateKeyReplyID([]byte(objectID), parse(objectID)); got != nil {
		t.Errorf("non-scalar id = %s, want nil", got)
	}
}

func TestSavePinsReportsWriteFailure(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "pins-t.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	g := &Guard{
		name:     "t",
		stateDir: dir,
		pins:     map[string]pinEntry{},
	}
	if err := g.savePins(); err == nil {
		t.Fatal("savePins returned nil when the destination is a directory")
	}
}

func TestAuditDropCounter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	g := &Guard{name: "t", log: f}
	g.event("start", nil)
	g.event("exit", nil)
	if got := g.droppedAudit.Load(); got != 2 {
		t.Fatalf("dropped audit counter = %d, want 2", got)
	}
}
