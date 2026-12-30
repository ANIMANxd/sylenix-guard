// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

func nativeSettings(home, id, bin, instance string) (nativeEdit, bool) {
	if id == "openclaw" {
		return clawPreview(home, bin, instance)
	}
	path := nativePath(home, id)
	if strings.HasPrefix(id, "hermes:") {
		path = clientConfig(home, id)
		id = "hermes"
	}
	if path == "" || !filepath.IsAbs(path) {
		return nativeEdit{}, false
	}
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil || !dir.IsDir() {
		return nativeEdit{}, false
	}
	edit := nativeEdit{path: path}
	raw, _, err := clientRead(path)
	missing := os.IsNotExist(err)
	if err != nil && !missing {
		return edit, false
	}
	edit.before = raw
	empty := []byte("{}\n")
	if id == "cursor" {
		empty = []byte("{\"version\":1}\n")
	}
	if id == "hermes" {
		empty = []byte{}
	}
	if missing {
		raw = empty
	}
	prior, _, err := clientRead(path + ".guard-native.bak")
	undo := err == nil
	if !undo && !os.IsNotExist(err) {
		return edit, false
	}
	plan := nativePlan{ID: instance, Missing: missing}
	if undo {
		if missing || json.Unmarshal(prior, &plan) != nil || hasDuplicateKeys(prior) || !nativeID.MatchString(plan.ID) {
			return edit, false
		}
		edit.prior = prior
		edit.route.Action = "disconnect"
		edit.route.Audit = nativeName(id, plan.ID)
	} else {
		if bytes.Contains(raw, []byte("native-hook")) {
			return edit, false
		}
		edit.route.Action = "connect"

	}
	cmd := nativeCommand(bin, id, plan.ID)
	if cmd == "" {
		return edit, false
	}
	var ok bool
	if id == "hermes" {
		edit.route.NeedsConsent = undo && !hermesApproved(filepath.Dir(path), cmd)
		edit.after, ok = nativeHermes(raw, cmd, undo)
	} else {
		edit.after, ok = nativeJSON(raw, id, cmd, undo, &plan)
	}
	if !ok || len(edit.after) > 4<<20 {
		return edit, false
	}
	if !undo {
		edit.next, _ = json.Marshal(plan)
	}
	edit.remove = undo && plan.Missing && bytes.Equal(edit.after, empty)
	edit.route.Pin = policyFingerprint([]byte(strings.Join([]string{path, id, cmd, edit.route.Action, policyFingerprint(edit.before), policyFingerprint(edit.after), string(edit.prior), string(edit.next)}, "\n")))
	return edit, true
}

func saveNative(path string, data []byte) bool {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return false
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if f.Close() != nil || err != nil {
		os.Remove(path)
		return false
	}
	return true
}

func applyNative(home, id, bin, instance, pin string) bool {
	e, ok := nativeSettings(home, id, bin, instance)
	if !ok || e.route.Pin != pin {
		return false
	}
	if id == "openclaw" {
		return applyClaw(e, bin)
	}
	backup := e.path + ".guard-native.bak"
	connect := e.route.Action == "connect"
	if !connect {
		_, version := readPermissions(e.route.Audit)
		if version != "missing" && !savePermissions(e.route.Audit, version, nativePermissions{}) {
			return false
		}
	}
	if connect && !saveNative(backup, e.next) {
		return false
	}
	applied := false
	defer func() {
		if connect && !applied {
			os.Remove(backup)
		}
	}()
	tmp, err := os.CreateTemp(filepath.Dir(e.path), ".guard-native-*")
	if err != nil {
		return false
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(e.after)
	if err == nil {
		err = tmp.Sync()
	}
	if tmp.Close() != nil || err != nil {
		return false
	}
	check, _, err := clientRead(e.path)
	if !connect {
		prior, _, problem := clientRead(backup)
		if problem != nil || !bytes.Equal(prior, e.prior) {
			return false
		}
	}
	if e.before == nil && os.IsNotExist(err) {
		applied = os.Link(tmp.Name(), e.path) == nil
	} else if err == nil && e.before != nil && bytes.Equal(check, e.before) {
		if e.remove {
			applied = os.Remove(e.path) == nil
		} else {
			applied = os.Rename(tmp.Name(), e.path) == nil
		}
	}
	return applied && (connect || os.Remove(backup) == nil)
}

func hermesApproved(dir, command string) bool {
	raw, _, err := clientRead(filepath.Join(dir, "shell-hooks-allowlist.json"))
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	var data struct {
		Approvals []struct{ Event, Command string }
	}
	if err != nil || hasDuplicateKeys(raw) || json.Unmarshal(raw, &data) != nil {
		return false
	}
	for _, a := range data.Approvals {
		if a.Event == "pre_tool_call" && a.Command == command {
			return true
		}
	}
	return false
}
