// SPDX-License-Identifier: Apache-2.0

package generate

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/ANIMANxd/sylenix-guard/internal/policy"
)

func writeLog(t *testing.T, rows string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, []byte(rows), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDraftDeterministicAndValid(t *testing.T) {
	path := writeLog(t, `
{"event":"observe","tool":"read_ticket","classes":["read_untrusted"],"dir_bucket":""}
{"event":"observe","tool":"get_customer","classes":["read_sensitive"],"dir_bucket":""}
{"event":"observe","tool":"update_ticket","classes":["write_scoped"],"dir_bucket":"dir_1"}
{"event":"observe","tool":"send_email","classes":["write_high_impact"],"dir_bucket":""}
{"event":"observe","tool":"notify","classes":["egress_external"],"dest_category":"destination"}
{"event":"observe","tool":"mystery","classes":[],"dir_bucket":""}
`)
	first, err := Draft(path)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Draft(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("draft is not deterministic")
	}
	pf, err := policy.Parse(first)
	if err != nil {
		t.Fatalf("draft is invalid: %v\n%s", err, first)
	}
	tools := pf.Servers["from-audit"].Tools
	if tools["read_ticket"].Class != "read_untrusted" {
		t.Fatalf("read_ticket class = %q", tools["read_ticket"].Class)
	}
	if tools["get_customer"].Class != "read_sensitive" {
		t.Fatalf("get_customer class = %q", tools["get_customer"].Class)
	}
	if tools["update_ticket"].Class != "write_scoped" ||
		len(tools["update_ticket"].AllowPaths) != 1 ||
		tools["update_ticket"].AllowPaths[0] != "<FILL_ALLOWED_DIR>" {
		t.Fatalf("update_ticket = %+v", tools["update_ticket"])
	}
	if tools["send_email"].Class != "write_high_impact" {
		t.Fatalf("send_email class = %q", tools["send_email"].Class)
	}
	if tools["notify"].Class != "egress_external" {
		t.Fatalf("notify class = %q", tools["notify"].Class)
	}
	if tools["mystery"].Class != "write_high_impact" {
		t.Fatalf("unknown class = %q", tools["mystery"].Class)
	}
}

func TestMultiDirectoryIsHighImpact(t *testing.T) {
	path := writeLog(t, `
{"event":"observe","tool":"write","classes":["write_scoped"],"dir_bucket":"dir_1"}
{"event":"observe","tool":"write","classes":["write_scoped"],"dir_bucket":"dir_2"}
`)
	data, err := Draft(path)
	if err != nil {
		t.Fatal(err)
	}
	pf, err := policy.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if pf.Servers["from-audit"].Tools["write"].Class != "write_high_impact" {
		t.Fatalf("multi-directory write = %q", pf.Servers["from-audit"].Tools["write"].Class)
	}
}
