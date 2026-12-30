// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

type nativeRoute struct {
	Permissions                nativePermissions
	Action, Pin, Reason, Audit string
	NeedsConsent               bool
}
type nativePlan struct {
	ID        string
	Missing   bool
	Container int
}
type nativeEdit struct {
	path          string
	before, after []byte
	prior, next   []byte
	remove        bool
	route         nativeRoute
}

func nativePath(home, id string) string {
	switch id {
	case "hermes":
		return clientConfig(home, id)
	case "claude":
		dir := os.Getenv("CLAUDE_CONFIG_DIR")
		if dir == "" {
			dir = filepath.Join(home, ".claude")
		}
		if filepath.IsAbs(dir) {
			return filepath.Join(dir, "settings.json")
		}
	case "cursor":
		return filepath.Join(home, ".cursor", "hooks.json")
	}
	return ""
}

// The command is built exclusively from the running executable and
// internally generated identifiers. No workspace or tool values enter it.
var nativeExecutable = regexp.MustCompile(`^[a-zA-Z0-9_./: -]+$`)

func nativeCommand(bin, id, instance string) string {
	bin = filepath.ToSlash(bin)
	if !filepath.IsAbs(bin) || strings.HasPrefix(bin, "//") || !nativeExecutable.MatchString(bin) || !nativeID.MatchString(instance) || nativeEvents[id] == "" {
		return ""
	}
	cmd := "\"" + bin + "\" native-hook " + id + " " + instance
	if runtime.GOOS == "windows" && (id == "cursor" || id == "claude") {
		cmd = "& " + cmd
	}
	return cmd
}

var hermesKey = regexp.MustCompile(`^([a-zA-Z0-9_.-]+):($|[ \t])`)

func nativeHermes(raw []byte, command string, undo bool) ([]byte, bool) {
	// No YAML rewriting. Insert a self-contained mapping at the beginning
	// so the final MCP entry and its reversible backup remain byte-identical.
	// Keep an existing UTF-8 BOM at the start of the stream.
	bom := []byte{}
	if bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) {
		bom, raw = raw[:3], raw[3:]
	}
	newline := "\n"
	if bytes.Contains(raw, []byte("\r\n")) {
		newline = "\r\n"
	}
	quoted, _ := json.Marshal(command)
	block := []byte(strings.ReplaceAll("hooks:\n  pre_tool_call:\n    - command: "+string(quoted)+"\n      timeout: 8\n      fail_closed: true\n", "\n", newline))
	if undo {
		if !bytes.HasPrefix(raw, block) {
			return nil, false
		}
		return append(append([]byte{}, bom...), raw[len(block):]...), true
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		// YAML accepts CRLF; key detection must not treat the CR as a value.
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, " ") {
			if len(seen) == 0 {
				return nil, false
			}
			continue
		}
		m := hermesKey.FindStringSubmatch(line)
		if m == nil || seen[m[1]] || strings.EqualFold(m[1], "hooks") {
			return nil, false
		}
		seen[m[1]] = true
	}
	out := append([]byte{}, bom...)
	out = append(out, block...)
	out = append(out, raw...)
	return out, true
}

// Locate a field without reserializing any other JSON value.
func nativeField(raw []byte, name string) (int, int) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, _ := dec.Token(); tok != json.Delim('{') {
		return -1, -1
	}
	for dec.More() {
		k, _ := dec.Token()
		var v json.RawMessage
		if dec.Decode(&v) != nil {
			return -1, -1
		}
		if k == name {
			end := int(dec.InputOffset())
			return end - len(v), end
		}
	}
	return -1, -1
}

func nativeJSON(raw []byte, id, command string, undo bool, plan *nativePlan) ([]byte, bool) {
	var doc map[string]json.RawMessage
	if !json.Valid(raw) || hasDuplicateKeys(raw) || hasFoldCollidingKeys(raw) || json.Unmarshal(raw, &doc) != nil || doc == nil {
		return nil, false
	}
	if !undo && doc["disableAllHooks"] != nil && string(doc["disableAllHooks"]) != "false" {
		return nil, false
	}
	if id == "cursor" && string(doc["version"]) != "1" {
		return nil, false
	}
	hook := map[string]any{"command": command, "timeout": 8}
	var item any = hook
	if id == "claude" {
		hook["type"] = "command"
		if runtime.GOOS == "windows" {
			hook["shell"] = "powershell"
		}
		item = map[string]any{"hooks": []any{hook}}
	} else {
		hook["failClosed"] = true
	}
	encoded, _ := json.Marshal(item)
	event := nativeEvents[id]
	// Append only at an object/array boundary. On removal, match the
	// exact generated fragment and leave every other byte untouched.
	at := bytes.LastIndexByte(raw, '}')
	fragment := []byte(`"hooks":{"` + event + `":[` + string(encoded) + `]}`)
	if undo {
		for level, token := range [][]byte{fragment, fragment[len(`"hooks":{`) : len(fragment)-1], encoded} {
			if plan.Container != level {
				continue
			}
			pos := bytes.Index(raw, token)
			if pos < 0 || bytes.Count(raw, token) != 1 {
				continue
			}
			end := pos + len(token)
			if pos > 0 && raw[pos-1] == ',' {
				pos--
			}
			original := bytes.Join([][]byte{raw[:pos], raw[end:]}, nil)
			if again, ok := nativeJSON(original, id, command, false, &nativePlan{}); ok && bytes.Equal(again, raw) {
				return original, true
			}
		}
		return nil, false
	}
	comma := len(doc) > 0
	start, end := nativeField(raw, "hooks")
	if start >= 0 {
		var hooks map[string]json.RawMessage
		if json.Unmarshal(raw[start:end], &hooks) != nil || hooks == nil {
			return nil, false
		}
		plan.Container = 1
		at = end - 1
		fragment = []byte(`"` + event + `":[` + string(encoded) + `]`)
		comma = len(hooks) > 0
		a, b := nativeField(raw[start:end], event)
		if a >= 0 {
			var existing []json.RawMessage
			if json.Unmarshal(raw[start+a:start+b], &existing) != nil || existing == nil {
				return nil, false
			}
			plan.Container = 2
			at = start + b - 1
			comma = len(existing) > 0
			fragment = encoded
		}
	}
	if comma {
		fragment = append([]byte(","), fragment...)
	}
	out := bytes.Join([][]byte{raw[:at], fragment, raw[at:]}, nil)
	return out, json.Valid(out)
}
