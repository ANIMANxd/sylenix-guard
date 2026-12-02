// SPDX-License-Identifier: Apache-2.0

// Package generate turns a local audit log into a deterministic draft policy.
package generate

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

type toolFacts struct {
	classes    map[string]bool
	dirBuckets map[string]bool
	egress     bool
	write      bool
	read       bool
	unknown    bool
}

// Draft reads auditJSONL and returns a policy YAML document. It never uses
// raw paths, hosts, argument values or content.
func Draft(auditPath string) ([]byte, error) {
	f, err := os.Open(auditPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	facts := map[string]*toolFacts{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 10<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal(line, &rec); err != nil {
			return nil, fmt.Errorf("invalid audit JSON")
		}
		tool, _ := rec["tool"].(string)
		if tool == "" {
			continue
		}
		fx := facts[tool]
		if fx == nil {
			fx = &toolFacts{classes: map[string]bool{}, dirBuckets: map[string]bool{}}
			facts[tool] = fx
		}
		for _, c := range stringList(rec["classes"]) {
			fx.classes[c] = true
		}
		if b, _ := rec["dir_bucket"].(string); b != "" {
			fx.dirBuckets[b] = true
		}
		if c, _ := rec["dest_category"].(string); c != "" && c != "none" {
			fx.egress = true
		}
		if rule, _ := rec["would_rule"].(string); strings.Contains(rule, "EGRESS") {
			fx.egress = true
		}
		if rule, _ := rec["rule"].(string); strings.Contains(rule, "EGRESS") {
			fx.egress = true
		}
		if event, _ := rec["event"].(string); event == "block" || event == "observe" {
			if wb, _ := rec["would_block"].(bool); wb {
				fx.unknown = true
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(facts) == 0 {
		return nil, fmt.Errorf("audit log has no tool observations")
	}
	tools := make([]string, 0, len(facts))
	for tool := range facts {
		tools = append(tools, tool)
	}
	sort.Strings(tools)

	var b strings.Builder
	b.WriteString("# Draft policy generated from audit observations.\n")
	b.WriteString("# Review every class and replace <FILL_ALLOWED_DIR> before signing.\n")
	b.WriteString("version: 1\n")
	b.WriteString("approval: dialog\n")
	b.WriteString("spotlight: true\n")
	hasEgress := false
	for _, fx := range facts {
		if chooseClass(fx) == "egress_external" {
			hasEgress = true
			break
		}
	}
	if hasEgress {
		b.WriteString("egress:\n")
		b.WriteString("  allow_hosts: []\n")
		b.WriteString("  deny_hosts: []\n")
	}
	b.WriteString("servers:\n")
	b.WriteString("  from-audit:\n")
	b.WriteString("    tools:\n")
	for _, tool := range tools {
		if !safeToolName(tool) {
			continue
		}
		fx := facts[tool]
		class := chooseClass(fx)
		fmt.Fprintf(&b, "      %s:\n", tool)
		fmt.Fprintf(&b, "        class: %s\n", class)
		if class == "write_scoped" {
			b.WriteString("        allow_paths:\n")
			b.WriteString("          - \"<FILL_ALLOWED_DIR>\"\n")
		}
		if fx.unknown && class == "read_untrusted" {
			b.WriteString("        # observed block; review whether this is actually a read\n")
		}
	}
	return []byte(b.String()), nil
}

func chooseClass(fx *toolFacts) string {
	if fx.classes["egress_external"] || fx.classes["egress"] || fx.egress {
		return "egress_external"
	}
	if fx.classes["write_high_impact"] || fx.classes["exec"] {
		return "write_high_impact"
	}
	if fx.classes["write_scoped"] || fx.classes["write"] {
		if len(fx.dirBuckets) == 1 {
			return "write_scoped"
		}
		return "write_high_impact"
	}
	if fx.classes["read_sensitive"] {
		return "read_sensitive"
	}
	if fx.classes["read_untrusted"] || fx.classes["read"] {
		return "read_untrusted"
	}
	return "write_high_impact"
}

func safeToolName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			continue
		}
		return false
	}
	return true
}

func stringList(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
