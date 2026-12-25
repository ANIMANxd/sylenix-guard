// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestRestartRejectsDamagedFinalRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	w, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Write(Record{"event": "check"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, damaged := range map[string][]byte{
		"missing delimiter": raw[:len(raw)-1],
		"modified event":    bytes.Replace(raw, []byte("check"), []byte("other"), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, damaged, 0600); err != nil {
				t.Fatal(err)
			}
			if w, err := Open(path, nil); err == nil {
				w.Close()
				t.Fatal("writer accepted damaged tail")
			}
			if err := Verify(path, nil); err == nil {
				t.Fatal("verifier accepted damaged tail")
			}
			if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, damaged) {
				t.Fatal("evidence changed")
			}
		})
	}
}

func TestRestartContinuityAndVerify(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	w, err := Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Write(Record{"event": "start"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Write(Record{"event": "allow", "tool": "read"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w, err = Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Write(Record{"event": "exit"}); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	rows, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("rows = %d", len(rows))
	}
	for i, row := range rows {
		if row["seq"].(float64) != float64(i+1) {
			t.Fatalf("seq at %d = %v", i, row["seq"])
		}
		if i > 0 && row["prev_hash"] != rows[i-1]["hash"] {
			t.Fatalf("prev_hash at %d does not link", i)
		}
	}
	if err := Verify(path, nil); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	data[len(data)-3] ^= 'x'
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Verify(path, nil); err == nil {
		t.Fatal("tampered file verified")
	}
}

func TestSignedAndTruncatedTail(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	w, err := Open(path, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Write(Record{"event": "start"}); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	if err := Verify(path, pub); err != nil {
		t.Fatal(err)
	}
	if err := Verify(path, nil); err != nil {
		t.Fatal(err)
	}
	resumed, err := Open(path, priv)
	if err != nil {
		t.Fatal(err)
	}
	resumed.Close()
	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := Open(path, otherKey); err == nil {
		other.Close()
		t.Fatal("accepted a tail signed by a different key")
	}
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString("{\"seq\":2")
	_ = f.Close()
	if _, err := Open(path, priv); err == nil {
		t.Fatal("corrupt tail was accepted")
	}
}

func TestLegacyUnchainedRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.jsonl")
	if err := os.WriteFile(path, []byte(`{"ts":"2026-01-01T00:00:00Z","event":"start"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, nil); err != ErrLegacyUnchained {
		t.Fatalf("legacy open err = %v", err)
	}
}
