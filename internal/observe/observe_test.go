// SPDX-License-Identifier: Apache-2.0

package observe

import (
	"path/filepath"
	"testing"

	"github.com/ANIMANxd/sylenix-guard/internal/audit"
	"github.com/ANIMANxd/sylenix-guard/internal/engine"
)

func TestRecorderWritesOnlyShadowFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	w, err := audit.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := &Recorder{Audit: w}
	rec.Record(engine.Observation{
		AgentID: "a", SessionID: "s", Server: "crm", Tool: "send_email",
		WouldBlock: true, WouldTaint: true, WouldRule: "TAINT_SINK",
		Classes: []string{"write_high_impact"}, DirBucket: "dir_1",
		DestCategory: "destination", ArgKeys: []string{"body", "to"},
	})
	_ = w.Close()
	rows, err := audit.Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0]["event"] != "observe" || rows[0]["dir_bucket"] != "dir_1" {
		t.Fatalf("row = %+v", rows)
	}
	if _, ok := rows[0]["arguments"]; ok {
		t.Fatal("observe record contains arguments")
	}
}
