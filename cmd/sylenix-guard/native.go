// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ANIMANxd/sylenix-guard/internal/audit"
	"github.com/ANIMANxd/sylenix-guard/internal/engine"
)

var nativeID = regexp.MustCompile(`^[a-f0-9]{24}$`)
var nativeEvents = map[string]string{"openclaw": "before_tool_call", "hermes": "pre_tool_call", "claude": "PreToolUse", "cursor": "preToolUse"}

func nativeName(id, instance string) string { return "native-" + id + "-" + instance }

// Validate the read target against the operator-selected workspace.
func nativeRead(cwd string, args map[string]any) bool {
	var target string
	for k, v := range args {
		switch k {
		case "path", "file_path", "filePath":
			p, ok := v.(string)
			if !ok || p == "" || target != "" {
				return false
			}
			target = p
		case "offset", "limit", "start_line", "end_line", "startLine", "endLine":
			n, ok := v.(float64)
			if !ok || n < 0 || n > 1<<31 || n != float64(int64(n)) {
				return false
			}
		default:
			return false
		}
	}
	if target == "" || !filepath.IsAbs(cwd) || filepath.Dir(cwd) == cwd {
		return false
	}
	for _, v := range []string{cwd, target} {
		p := filepath.ToSlash(v)
		if strings.HasPrefix(p, "//") || strings.ContainsAny(p[len(filepath.VolumeName(v)):], ":%$~*?\"<>|\x00\r\n\\") || strings.Contains("/"+p+"/", "/../") || strings.TrimSpace(v) != v {
			return false
		}
	}
	path := target
	if !filepath.IsAbs(path) {
		if !filepath.IsLocal(path) {
			return false
		}
		path = filepath.Join(cwd, path)
	}
	rel, err := filepath.Rel(cwd, path)
	if err != nil || !filepath.IsLocal(rel) || rel == "." {
		return false
	}
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		if strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".") || strings.TrimSpace(part) != part {
			return false
		}
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".md", ".txt", ".rst", ".go", ".py", ".js", ".ts", ".tsx", ".jsx", ".css", ".html", ".java", ".rs", ".c", ".cpp", ".h", ".rb", ".swift", ".kt", ".sh", ".sql":
	default:
		return false
	}
	scan := engine.ScanArgs(map[string]any{"path": path}, nil, nil)
	if scan.Ambiguous || scan.Sensitive || scan.Protected || scan.Credential || scan.Egress || len(scan.Paths) != 1 || engine.IsHardSensitivePath(path, nil) {
		return false
	}
	// A hook cannot bind a file descriptor to the host's subsequent read.
	// Reject links here and require a trusted local workspace. Windows paths
	// are case-insensitive, so EvalSymlinks returning the on-disk casing must
	// not reject an otherwise identical path.
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		if !strings.EqualFold(real, filepath.Clean(path)) {
			return false
		}
	} else if real != filepath.Clean(path) {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

func nativeDecision(id string, b []byte, permissions nativePermissions) (tool, rule, session string) {
	invalid := func() (string, string, string) { return "unknown", "NATIVE_INVALID", "" }
	if !utf8.Valid(b) || !json.Valid(b) || hasDuplicateKeys(b) || hasFoldCollidingKeys(b) {
		return invalid()
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(b, &obj) != nil {
		return invalid()
	}
	str := func(k string) string { var v string; _ = json.Unmarshal(obj[k], &v); return v }
	if str("hook_event_name") != nativeEvents[id] || str("tool_name") == "" {
		return invalid()
	}
	var args map[string]any
	if json.Unmarshal(obj["tool_input"], &args) != nil || args == nil {
		return invalid()
	}
	if sid := str("session_id"); sid != "" {
		session = controlHash(id + "-" + sid)
	} else if sid := str("conversation_id"); sid != "" {
		session = controlHash(id + "-" + sid)
	}
	name := str("tool_name")
	switch id + "/" + name {
	case "openclaw/read", "hermes/read_file", "claude/Read", "cursor/Read", "cursor/ReadFile", "cursor/read_file":
		if permissions.permitsRead(args) {
			return name, "NATIVE_SCOPED_READ", session
		}
		return name, "NATIVE_READ_SCOPE", session
	}
	if permissions.permitsNote(id, name, args) {
		return name, "NATIVE_NEW_NOTE", session
	}
	switch name {
	case "exec", "terminal", "Shell", "Bash", "PowerShell", "execute_code", "run_terminal_cmd":
		return name, "NATIVE_EXEC", session
	case "write", "edit", "Edit", "Write", "Delete", "write_file", "patch", "edit_file", "NotebookEdit":
		return name, "NATIVE_WRITE", session
	case "WebFetch", "WebSearch", "web_search", "web_extract", "browser_navigate":
		return name, "NATIVE_NETWORK", session
	}
	return "unknown", "NATIVE_UNCLASSIFIED", session
}

// Serialize independent hook subprocesses. A busy/stale lock or unreadable
// audit tail blocks the request. No tool arguments or host session IDs are stored.
func nativeRecord(name, tool, rule, session string) bool {
	dir, err := defaultStateDir()
	if err != nil || os.MkdirAll(dir, 0700) != nil {
		return false
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() {
		return false
	}
	path := filepath.Join(dir, "audit-"+name+".jsonl")
	lock := path + ".lock"
	deadline := time.Now().Add(time.Second)
	for {
		err = os.Mkdir(lock, 0700)
		if err == nil {
			break
		}
		if !os.IsExist(err) || time.Now().After(deadline) {
			return false
		}
		time.Sleep(15 * time.Millisecond)
	}
	defer os.Remove(lock)
	if st, err = os.Lstat(path); err == nil {
		if !st.Mode().IsRegular() {
			return false
		}
	} else if !os.IsNotExist(err) {
		return false
	}
	w, err := audit.Open(path, nil)
	if err != nil {
		return false
	}
	d := "deny"
	if rule == "NATIVE_SCOPED_READ" || rule == "NATIVE_NEW_NOTE" {
		d = "allow"
	}
	err = w.Write(audit.Record{"event": "check", "agent_id": name, "session_id": session, "decision": d, "rule": rule, "tool": tool})
	if err == nil {
		err = w.Sync()
	}
	return w.Close() == nil && err == nil
}

func runNative(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 2 || nativeEvents[args[0]] == "" || !nativeID.MatchString(args[1]) {
		return 2
	}
	id := args[0]
	b, err := io.ReadAll(io.LimitReader(in, (1<<20)+1))
	if err != nil || len(b) > 1<<20 {
		b = nil
	}
	permissions, _ := readPermissions(nativeName(id, args[1]))
	tool, rule, session := nativeDecision(id, bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf}), permissions)
	if !nativeRecord(nativeName(id, args[1]), tool, rule, session) {
		rule = "NATIVE_AUDIT_UNAVAILABLE"
	}
	allow := rule == "NATIVE_SCOPED_READ" || rule == "NATIVE_NEW_NOTE"
	result := map[string]any{}
	if !allow {
		msg := "Guard native policy blocked this action (" + rule + "): " + nativeReason(rule) + "."
		switch id {
		case "openclaw":
			result = map[string]any{"block": true, "blockReason": msg}
		case "hermes":
			result = map[string]any{"action": "block", "message": msg}
		case "claude":
			result["hookSpecificOutput"] = map[string]string{"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": msg}
		case "cursor":
			result = map[string]any{"permission": "deny", "user_message": msg, "agent_message": msg}
		}
	} else if id == "openclaw" {
		result["block"] = false
	} else if id == "cursor" {
		result["permission"] = "allow"
	}
	if json.NewEncoder(out).Encode(result) != nil {
		fmt.Fprintln(os.Stderr, "Guard hook response failed")
		return 2
	}
	return 0
}

func nativeReason(rule string) string {
	switch rule {
	case "NATIVE_READ_SCOPE":
		return "use an absolute path to a permitted existing file inside the selected workspace"
	case "NATIVE_EXEC":
		return "terminal and shell tools are not allowed by the native policy"
	case "NATIVE_WRITE":
		return "only new text notes in GuardNotes can be authorized"
	case "NATIVE_NETWORK":
		return "network and browser tools are not allowed by the native policy"
	case "NATIVE_UNCLASSIFIED":
		return "unsupported or unclassified tools are not allowed by the native policy"
	case "NATIVE_INVALID":
		return "the hook request was malformed or ambiguous"
	case "NATIVE_AUDIT_UNAVAILABLE":
		return "the local audit log is unavailable"
	default:
		return "the action is not permitted by the native policy"
	}
}
