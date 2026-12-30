// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/json"
	"github.com/ANIMANxd/sylenix-guard/internal/engine"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"
)

type nativePermissions struct {
	Root                     string
	Documents, Source, Notes bool
}

var nativeAuditName = regexp.MustCompile(`^native-(hermes|claude|cursor|openclaw)-[a-f0-9]{24}$`)
var noteFile = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,79}\.txt$`)

// Same local path modulo the host filesystem's normal case rules. Windows
// paths are case-insensitive; EvalSymlinks returns the on-disk casing.
func sameLocalPath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

func localFolder(path string) bool {
	if !filepath.IsAbs(path) || filepath.Dir(path) == path || strings.HasPrefix(filepath.ToSlash(path), "//") || strings.ContainsAny(filepath.ToSlash(path)[len(filepath.VolumeName(path)):], ":*?\"<>|%$~\\\x00\r\n") || strings.Contains("/"+filepath.ToSlash(path)+"/", "/../") {
		return false
	}
	if home, e := os.UserHomeDir(); e != nil || strings.EqualFold(filepath.Clean(home), filepath.Clean(path)) {
		return false
	}
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".") || strings.TrimSpace(part) != part {
			return false
		}
	}
	if engine.IsHardSensitivePath(path, nil) || engine.IsSensitivePath(path) {
		return false
	}
	for p := filepath.Clean(path); ; p = filepath.Dir(p) {
		st, e := os.Lstat(p)
		if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return false
		}
		if filepath.Dir(p) == p {
			break
		}
	}
	real, e := filepath.EvalSymlinks(path)
	return e == nil && sameLocalPath(real, path)
}

func (p nativePermissions) valid() bool {
	if p.Root == "" {
		return !p.Documents && !p.Source && !p.Notes
	}
	return localFolder(p.Root)
}

func (p nativePermissions) permitsRead(args map[string]any) bool {
	var path string
	for _, k := range []string{"path", "file_path", "filePath"} {
		if v, ok := args[k].(string); ok {
			path = v
		}
	}
	if !filepath.IsAbs(path) || !p.valid() || p.Root == "" {
		return false
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".md", ".txt", ".rst":
		if !p.Documents {
			return false
		}
	default:
		if !p.Source {
			return false
		}
	}
	return nativeRead(p.Root, args)
}

// Limited to new plain-text files directly under a dedicated, existing
// output folder. Host dispatch is separate, so this requires trusted folders.
func (p nativePermissions) permitsNote(id, name string, args map[string]any) bool {
	if !p.Notes || !p.valid() || len(args) != 2 {
		return false
	}
	key := "file_path"
	switch id + "/" + name {
	case "openclaw/write", "hermes/write_file":
		key = "path"
	case "claude/Write":
	case "cursor/Write":
		if _, ok := args["path"]; ok {
			key = "path"
		}
	default:
		return false
	}
	path, ok := args[key].(string)
	if !ok || !filepath.IsAbs(path) {
		return false
	}
	if _, ok := args["content"].(string); !ok {
		return false
	}
	dir := filepath.Join(p.Root, "GuardNotes")
	// Reject ambiguous components before any comparison that cleans a path.
	if filepath.FromSlash(path) != filepath.Clean(path) || !filepath.IsLocal(filepath.Base(path)) || !noteFile.MatchString(filepath.Base(path)) || !sameLocalPath(filepath.Dir(path), dir) || !localFolder(dir) {
		return false
	}
	parent, err := os.Stat(filepath.Dir(path))
	expected, e := os.Stat(dir)
	if err != nil || e != nil || !os.SameFile(parent, expected) {
		return false
	}
	scan := engine.ScanArgs(map[string]any{"path": path}, nil, nil)
	if scan.Sensitive || scan.Credential || scan.Protected || scan.Egress || scan.Ambiguous || len(scan.Paths) != 1 || engine.IsHardSensitivePath(path, nil) {
		return false
	}
	_, err = os.Lstat(path)
	return os.IsNotExist(err)
}

func permissionsPath(name string) string {
	dir, err := defaultStateDir()
	if err != nil || !nativeAuditName.MatchString(name) {
		return ""
	}
	return filepath.Join(dir, name+".permissions.json")
}
func readPermissions(name string) (nativePermissions, string) {
	path := permissionsPath(name)
	raw, _, err := clientRead(path)
	if os.IsNotExist(err) {
		return nativePermissions{}, "missing"
	}
	if err != nil {
		return nativePermissions{}, ""
	}
	var p nativePermissions
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if !utf8.Valid(raw) || !json.Valid(raw) || hasDuplicateKeys(raw) || hasFoldCollidingKeys(raw) || d.Decode(&p) != nil {
		return nativePermissions{}, policyFingerprint(raw)
	}
	return p, policyFingerprint(raw)
}
func savePermissions(name, version string, p nativePermissions) bool {
	path := permissionsPath(name)
	if path == "" || version == "" || !p.valid() {
		return false
	}
	dir := filepath.Dir(path)
	if os.MkdirAll(dir, 0700) != nil {
		return false
	}
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() {
		return false
	}
	lock := path + ".lock"
	if os.Mkdir(lock, 0700) != nil {
		return false
	}
	defer os.Remove(lock)
	_, v := readPermissions(name)
	if v != version {
		return false
	}
	raw, _ := json.Marshal(p)
	tmp, e := os.CreateTemp(dir, ".permissions-*")
	if e != nil {
		return false
	}
	defer os.Remove(tmp.Name())
	_, e = tmp.Write(raw)
	if e == nil {
		e = tmp.Sync()
	}
	if tmp.Close() != nil || e != nil {
		return false
	}
	return os.Rename(tmp.Name(), path) == nil
}

func (c *localConsole) changePermissions(home string, raw []byte) bool {
	ok, _ := c.changePermissionsResult(home, raw)
	return ok
}

func (c *localConsole) changePermissionsResult(home string, raw []byte) (bool, string) {
	var req struct {
		Pin         string
		Permissions *nativePermissions
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if !utf8.Valid(raw) || !json.Valid(raw) || hasDuplicateKeys(raw) || hasFoldCollidingKeys(raw) || d.Decode(&req) != nil || req.Permissions == nil {
		return false, "Invalid permission request."
	}
	c.clientMu.Lock()
	defer c.clientMu.Unlock()
	plan, ok := c.clientPlans[req.Pin]
	if !ok || plan.native == "" || plan.version == "" || !time.Now().Before(plan.expires) {
		return false, "Scan again before saving permissions."
	}
	p := *req.Permissions
	if p.Root == "" && (p.Documents || p.Source || p.Notes) {
		return false, "Enter an existing workspace folder before enabling permissions."
	}
	if p.Root != "" && !localFolder(p.Root) {
		return false, "Choose an existing local workspace folder. Do not use your home folder, symlinks, hidden folders or unsupported paths."
	}
	if p.Notes && !localFolder(filepath.Join(p.Root, "GuardNotes")) {
		return false, "Create a GuardNotes subfolder inside the workspace before enabling new notes."
	}
	edit, ok := nativeSettings(home, plan.client, c.binary, plan.native)
	if !ok || edit.route.Action != "disconnect" || edit.route.Pin != plan.route.Pin {
		return false, "Settings changed. Scan again before saving permissions."
	}
	if !savePermissions(edit.route.Audit, plan.version, p) {
		return false, "Could not save permissions. Scan again and retry."
	}
	delete(c.clientPlans, req.Pin)
	return true, ""
}
