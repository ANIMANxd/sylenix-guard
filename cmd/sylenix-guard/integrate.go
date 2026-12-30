// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"unicode/utf8"
)

type clientRoute struct {
	Name, Action, Pin, Reason string
}
type clientPreview struct {
	Profiles []string
	Native   nativeRoute
	State    string
	Routes   []clientRoute
}
type clientEntry struct {
	openclaw    bool
	raw         json.RawMessage
	fields      map[string]json.RawMessage
	start, end  int
	indent, eol string
}

var errClient = errors.New("unsupported settings or changed file")

func clientConfig(home, id string) string {
	if name, ok := strings.CutPrefix(id, "hermes:"); ok {
		if !consoleName.MatchString(name) || !filepath.IsLocal(name) {
			return ""
		}
		root := filepath.Dir(clientConfig(home, "hermes"))
		for _, part := range []string{"profiles", name} {
			root = filepath.Join(root, part)
			info, err := os.Lstat(root)
			if err != nil || !info.IsDir() || info.Name() != part {
				return ""
			}
		}
		file := filepath.Join(root, "config.yaml")
		if st, err := os.Lstat(file); err == nil && st.Mode().IsRegular() {
			return file
		}
		return ""
	}
	switch id {
	case "hermes":
		if dir := os.Getenv("HERMES_HOME"); filepath.IsAbs(dir) {
			return filepath.Join(dir, "config.yaml")
		}
		if runtime.GOOS == "windows" {
			dir := filepath.Join(home, "AppData", "Local", "hermes")
			if st, err := os.Stat(dir); err == nil && st.IsDir() {
				return filepath.Join(dir, "config.yaml")
			}
		}
		return filepath.Join(home, ".hermes", "config.yaml")
	case "openclaw":
		return filepath.Join(home, ".openclaw", "openclaw.json")
	case "claude":
		return filepath.Join(home, ".claude.json")
	case "cursor":
		return filepath.Join(home, ".cursor", "mcp.json")
	}
	return ""
}
func clientRead(path string) ([]byte, os.FileMode, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, 0, err
	}
	if !info.Mode().IsRegular() || info.Size() > 4<<20 {
		return nil, 0, errClient
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !os.SameFile(info, st) {
		return nil, 0, errClient
	}
	b, err := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	if err != nil || int64(len(b)) != info.Size() || !utf8.Valid(b) {
		return nil, 0, errClient
	}
	return b, info.Mode().Perm(), nil
}
func jsonEntries(b []byte) (map[string]clientEntry, error) {
	var doc struct {
		Servers map[string]json.RawMessage `json:"mcpServers"`
	}
	if !json.Valid(b) || hasDuplicateKeys(b) || json.Unmarshal(b, &doc) != nil {
		return nil, errClient
	}
	// Locate each original value by decoder offset. Identical entries and
	// unrelated client state must survive an edit byte for byte.
	out := map[string]clientEntry{}
	d := json.NewDecoder(bytes.NewReader(b))
	if tok, _ := d.Token(); tok != json.Delim('{') {
		return nil, errClient
	}
	for d.More() {
		k, _ := d.Token()
		if k != "mcpServers" {
			var skip json.RawMessage
			if d.Decode(&skip) != nil {
				return nil, errClient
			}
			continue
		}
		if tok, _ := d.Token(); tok != json.Delim('{') {
			return nil, errClient
		}
		for d.More() {
			key, _ := d.Token()
			var e clientEntry
			if d.Decode(&e.raw) != nil {
				return nil, errClient
			}
			e.end = int(d.InputOffset())
			e.start = e.end - len(e.raw)
			if json.Unmarshal(e.raw, &e.fields) != nil {
				e.fields = nil
			}
			out[key.(string)] = e
		}
		if _, err := d.Token(); err != nil {
			return nil, errClient
		}
	}
	return out, nil
}

// Only edit a conventional block-style mcp_servers mapping. Keep the
// surrounding Hermes configuration opaque, including unrelated secrets.
func hermesEntries(b []byte) (map[string]clientEntry, error) {
	out := map[string]clientEntry{}
	eol := "\n"
	if bytes.Contains(b, []byte("\r\n")) {
		eol = "\r\n"
	}
	inside, seen := false, false
	level, pos := 0, 0
	current := ""
	finish := func(end int) {
		if current == "" {
			return
		}
		e := out[current]
		e.end = end
		e.raw = b[e.start:end]
		val, err := parseYAML(bytes.TrimPrefix(bytes.ReplaceAll(e.raw, []byte("\n"+e.indent), []byte("\n")), []byte(e.indent)))
		if err == nil {
			if m, ok := val.(map[string]any); ok {
				if v, ok := m[current].(map[string]any); ok {
					data, _ := json.Marshal(v)
					_ = json.Unmarshal(data, &e.fields)
				}
			}
		}
		out[current] = e
		current = ""
	}
	for _, line := range strings.SplitAfter(string(b), "\n") {
		at := pos
		pos += len(line)
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if strings.Contains(line, "\t") {
			return nil, errClient
		}
		depth := len(line) - len(strings.TrimLeft(line, " "))
		if depth == 0 {
			finish(at)
			inside = false
			if strings.TrimSpace(stripYAMLComment(t)) == "mcp_servers:" {
				if seen {
					return nil, errClient
				}
				seen = true
				inside = true
			} else if strings.HasPrefix(t, "mcp_servers:") && t != "mcp_servers: {}" {
				return nil, errClient
			}
			continue
		}
		if !inside {
			continue
		}
		if level == 0 {
			level = depth
		}
		if depth < level {
			return nil, errClient
		}
		if depth == level {
			finish(at)
			if !strings.HasSuffix(t, ":") {
				return nil, errClient
			}
			current = strings.TrimSuffix(t, ":")
			if !consoleName.MatchString(current) {
				return nil, errClient
			}
			if _, ok := out[current]; ok {
				return nil, errClient
			}
			out[current] = clientEntry{start: at, indent: strings.Repeat(" ", level), eol: eol}
		}
	}
	finish(len(b))
	return out, nil
}
func parseClient(id string, b []byte) (map[string]clientEntry, error) {
	if id == "hermes" {
		return hermesEntries(b)
	}
	if id == "openclaw" {
		if !json.Valid(b) || hasDuplicateKeys(b) || hasFoldCollidingKeys(b) || !bytes.HasPrefix(bytes.TrimSpace(b), []byte("{")) {
			return nil, errClient
		}
		start, end := nativeField(b, "mcp")
		if start < 0 {
			return map[string]clientEntry{}, nil
		}
		if b[start] != '{' {
			return nil, errClient
		}
		a, z := nativeField(b[start:end], "servers")
		if a < 0 {
			return map[string]clientEntry{}, nil
		}
		prefix := []byte(`{"mcpServers":`)
		entries, err := jsonEntries(bytes.Join([][]byte{prefix, b[start+a : start+z], []byte("}")}, nil))
		for k, e := range entries {
			e.start += start + a - len(prefix)
			e.end += start + a - len(prefix)
			e.openclaw = true
			entries[k] = e
		}
		return entries, err
	}
	return jsonEntries(b)
}
func wrapClient(e clientEntry, bin, name string) ([]byte, string) {
	var command, kind string
	var args []string
	if _, ok := e.fields["url"]; ok {
		return nil, "Use A server link for HTTP. Native tools are outside this route."
	}
	if json.Unmarshal(e.fields["command"], &command) != nil || strings.TrimSpace(command) == "" {
		return nil, "No supported local command."
	}
	if strings.Contains(strings.ToLower(filepath.Base(command)), "sylenix-guard") {
		return nil, "Already wrapped outside this setup."
	}
	if v, ok := e.fields["args"]; ok && json.Unmarshal(v, &args) != nil {
		return nil, "Use a list of text arguments."
	}
	if v, ok := e.fields["type"]; ok && (json.Unmarshal(v, &kind) != nil || kind != "stdio") {
		return nil, "Unsupported transport."
	}
	if e.openclaw {
		if v, ok := e.fields["transport"]; ok && (json.Unmarshal(v, &kind) != nil || kind != "stdio") {
			return nil, "Only stdio servers are supported."
		}
		if v, ok := e.fields["enabled"]; ok && string(v) != "true" {
			return nil, "Disabled in OpenClaw."
		}
	}
	for k := range e.fields {
		if e.openclaw && (k == "enabled" || k == "transport" || k == "workingDirectory") {
			continue
		}
		if k == "command" || k == "args" {
			continue
		}
		if e.indent != "" || k != "type" && k != "env" && k != "cwd" && k != "disabled" && k != "alwaysAllow" {
			return nil, "Additional settings need manual review."
		}
	}
	args = append([]string{"--name", name, "--approve", "deny", "--", command}, args...)
	cmd, _ := json.Marshal(bin)
	list, _ := json.Marshal(args)
	if e.indent != "" {
		prefix := e.indent + "  "
		// Emit one quoted scalar per argument to preserve punctuation.
		var w strings.Builder
		w.WriteString(e.indent + name + ":" + e.eol + prefix + "command: " + string(cmd) + e.eol + prefix + "args:" + e.eol)
		for _, arg := range args {
			v, _ := json.Marshal(arg)
			w.WriteString(prefix + "  - " + string(v) + e.eol)
		}
		return []byte(w.String()), ""
	}
	e.fields["command"] = cmd
	e.fields["args"] = list
	raw, _ := json.Marshal(e.fields)
	return raw, ""
}

type clientBackup struct {
	Original []byte
	Wrapped  string
}

// JSON clients can reformat the server block on exit. Ignore only layout
// and object key order when matching the installed wrapper to its backup.
func entryDigest(id string, raw []byte) string {
	if id != "hermes" && json.Valid(raw) {
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		var v any
		if d.Decode(&v) == nil {
			if data, err := json.Marshal(v); err == nil {
				raw = data
			}
		}
	}
	return policyFingerprint(raw)
}
func planClient(path, id, bin, name string, e clientEntry, digest string) (clientRoute, []byte, string) {
	r := clientRoute{Name: name}
	if !consoleName.MatchString(name) {
		return clientRoute{Reason: "Unsupported server name."}, nil, ""
	}
	backup := path + ".guard-" + controlHash(name) + ".bak"
	prior, _, err := clientRead(backup)
	var next []byte
	if err == nil {
		var saved clientBackup
		if json.Unmarshal(prior, &saved) != nil || saved.Wrapped != entryDigest(id, e.raw) {
			r.Reason = "Settings changed since connection. Review the backup before editing."
			return r, nil, ""
		}
		next = saved.Original
		r.Action = "disconnect"
	} else if os.IsNotExist(err) {
		next, r.Reason = wrapClient(e, bin, name)
		if next == nil {
			return r, nil, ""
		}
		r.Action = "connect"
	} else {
		r.Reason = "Backup unavailable."
		return r, nil, ""
	}
	r.Pin = policyFingerprint([]byte(strings.Join([]string{path, bin, id, name, r.Action, digest, policyFingerprint(next)}, "\n")))
	return r, next, backup
}
func previewClient(home, id, bin string) clientPreview {
	path := clientConfig(home, id)
	if strings.HasPrefix(id, "hermes:") {
		id = "hermes"
	}
	raw, _, err := clientRead(path)
	if os.IsNotExist(err) {
		return clientPreview{State: "missing"}
	}
	if err != nil {
		return clientPreview{State: "unavailable"}
	}
	entries, err := parseClient(id, raw)
	if err != nil || len(entries) > 256 {
		return clientPreview{State: "unsupported"}
	}
	result := clientPreview{State: "ready"}
	digest := policyFingerprint(raw)
	for name, e := range entries {
		route, _, _ := planClient(path, id, bin, name, e, digest)
		result.Routes = append(result.Routes, route)
	}
	sort.Slice(result.Routes, func(i, j int) bool { return result.Routes[i].Name < result.Routes[j].Name })
	return result
}
func applyClient(home, bin, id, name, action, pin string) error {
	path := clientConfig(home, id)
	if strings.HasPrefix(id, "hermes:") {
		id = "hermes"
	}
	if path == "" || !consoleName.MatchString(name) || !revisionID.MatchString(pin) {
		return errClient
	}
	raw, mode, err := clientRead(path)
	if err != nil {
		return errClient
	}
	entries, err := parseClient(id, raw)
	e, ok := entries[name]
	if err != nil || !ok {
		return errClient
	}
	r, next, backup := planClient(path, id, bin, name, e, policyFingerprint(raw))
	if r.Action != action || r.Pin != pin {
		return errClient
	}
	updated := bytes.Join([][]byte{raw[:e.start], next, raw[e.end:]}, nil)
	parsed, err := parseClient(id, updated)
	if err != nil || len(parsed) != len(entries) || !bytes.Equal(parsed[name].raw, next) || parsed[name].fields == nil || len(updated) > 4<<20 {
		return errClient
	}
	if action == "connect" {
		var cmd string
		if json.Unmarshal(parsed[name].fields["command"], &cmd) != nil || cmd != bin {
			return errClient
		}
	} else {
		// Only reverse a wrapper that can be reproduced from this backup.
		wrapped, _ := wrapClient(parsed[name], bin, name)
		if wrapped == nil || entryDigest(id, wrapped) != entryDigest(id, e.raw) {
			return errClient
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".guard-edit-*")
	if err != nil {
		return errClient
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(updated)
	if err == nil {
		err = tmp.Chmod(mode & 0600)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if tmp.Close() != nil || err != nil {
		return errClient
	}
	if action == "connect" {
		data, _ := json.Marshal(clientBackup{e.raw, entryDigest(id, next)})
		if len(data) > 4<<20 {
			return errClient
		}
		f, err := os.OpenFile(backup, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return errClient
		}
		_, err = f.Write(data)
		if err == nil {
			err = f.Sync()
		}
		if f.Close() != nil || err != nil {
			os.Remove(backup)
			return errClient
		}
	}
	check, _, err := clientRead(path)
	if err != nil || !bytes.Equal(check, raw) || os.Rename(tmp.Name(), path) != nil {
		if action == "connect" {
			os.Remove(backup)
		}
		return errClient
	}
	if action == "disconnect" {
		if err = os.Remove(backup); err != nil {
			fmt.Fprintln(os.Stderr, "Restored. Remove the leftover backup manually.")
		}
	}
	return nil
}
func runIntegrate(args []string) int {
	home, err := os.UserHomeDir()
	bin, e := os.Executable()
	if err != nil || e != nil || len(args) != 4 || applyClient(home, bin, args[0], args[1], args[2], args[3]) != nil {
		fmt.Fprintln(os.Stderr, "Cannot apply this preview. Close the client and refresh Connect agent.")
		return 2
	}
	fmt.Println("Settings updated. Restart the client and verify a new tool call.")
	return 0
}

func hermesProfiles(home string) []string {
	root := filepath.Join(filepath.Dir(clientConfig(home, "hermes")), "profiles")
	st, err := os.Lstat(root)
	if err != nil || !st.IsDir() {
		return nil
	}
	items, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var names []string
	for _, item := range items {
		if item.IsDir() && clientConfig(home, "hermes:"+item.Name()) != "" {
			names = append(names, item.Name())
		}
	}
	return names
}
