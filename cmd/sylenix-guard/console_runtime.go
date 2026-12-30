// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// Trusted local user state, not remote attestation. Never include policy
// contents, arguments, endpoints, keys or process identifiers in the API.
type runtimePolicy struct {
	Transport, Digest, Mode, Approval string
	Port                              int
}
type runtimeRecord struct {
	Policy           runtimePolicy
	PID              int
	Started, Binding string
}

func policyFingerprint(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
func runtimePort(ln net.Listener) int {
	if addr, ok := ln.Addr().(*net.TCPAddr); ok {
		return addr.Port
	}
	return 0
}
func (g *Guard) publishRuntime(transport string, port int) func() {
	if g.team != nil {
		return func() {}
	}
	mode := "enforce"
	if g.observe {
		mode = "observe"
	}
	return publishRuntime(g.stateDir, g.name, runtimePolicy{transport, g.loadedDigest, mode, g.approve, port})
}

// Best effort. Reporting must never affect enforcement or its startup.
func publishRuntime(dir, name string, policy runtimePolicy) func() {
	noop := func() {}
	if dir == "" || !consoleName.MatchString(name) {
		return noop
	}
	pid := os.Getpid()
	start, ok := processStartTime(pid)
	if !ok || start == "" {
		return noop
	}
	binding := controlHash(name)
	data, err := json.Marshal(runtimeRecord{policy, pid, start, binding})
	if err != nil {
		return noop
	}
	f, err := os.CreateTemp(dir, "runtime-"+binding+"-*.json")
	if err != nil {
		return noop
	}
	remove := func() { _ = os.Remove(f.Name()) }
	_, err = f.Write(data)
	if f.Close() != nil || err != nil {
		remove()
		return noop
	}
	return remove
}

func (p runtimePolicy) valid() bool {
	return (p.Transport == "stdio" || p.Transport == "http" || p.Transport == "sidecar") &&
		(revisionID.MatchString(p.Digest) || p.Digest == "" && p.Transport != "sidecar") &&
		(p.Approval == "deny" || p.Approval == "webhook" || p.Approval == "dialog") &&
		(p.Mode == "observe" || p.Mode == "enforce") && p.Port >= 0 && p.Port <= 65535
}

func runtimeStatus(dir, name string) (string, *runtimePolicy) {
	if dir == "" || !consoleName.MatchString(name) {
		return "unavailable", nil
	}
	d, err := os.Open(dir)
	if os.IsNotExist(err) {
		return "absent", nil
	}
	if err != nil {
		return "unavailable", nil
	}
	defer d.Close()
	binding := controlHash(name)
	var active *runtimePolicy
	examined := 0
	for {
		batch, end := d.ReadDir(128)
		for _, entry := range batch {
			if !strings.HasPrefix(entry.Name(), "runtime-"+binding+"-") || !strings.HasSuffix(entry.Name(), ".json") {
				continue
			}
			examined++
			if examined > 64 {
				return "unavailable", nil
			}
			path := filepath.Join(dir, entry.Name())
			info, e := os.Lstat(path)
			if e != nil || !info.Mode().IsRegular() || info.Size() > 1024 {
				return "unavailable", nil
			}
			f, e := os.Open(path)
			if e != nil {
				return "unavailable", nil
			}
			data, e := io.ReadAll(io.LimitReader(f, 1025))
			f.Close()
			var rec runtimeRecord
			if e != nil || len(data) > 1024 || json.Unmarshal(data, &rec) != nil || rec.Binding != binding || rec.PID <= 0 || rec.Started == "" || !rec.Policy.valid() {
				return "unavailable", nil
			}
			start, ok := processStartTime(rec.PID)
			if !ok && processAlive(rec.PID) {
				return "unavailable", nil
			}
			if !ok || start != rec.Started {
				continue
			}
			if active != nil {
				return "ambiguous", nil
			}
			active = &rec.Policy
		}
		if end == io.EOF {
			break
		}
		if end != nil {
			return "unavailable", nil
		}
	}
	if active == nil {
		return "absent", nil
	}
	return "running", active
}

func (c *localConsole) runtime(w http.ResponseWriter, r *http.Request) {
	input, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64))
	name := string(input)
	dir := c.stateDir
	if c.path != "" {
		if filepath.Base(c.path) != "audit-"+name+".jsonl" {
			dir = ""
		} else {
			dir = filepath.Dir(c.path)
		}
	}
	if err != nil || !consoleName.MatchString(name) {
		http.Error(w, "Invalid server name.", 400)
		return
	}
	status, policy := runtimeStatus(dir, name)
	saved := false
	if policy != nil && policy.Digest != "" && c.draftDir != "" {
		if root, e := c.revisionRoot(false); e == nil {
			_, e = readRevision(root, policy.Digest)
			root.Close()
			saved = e == nil
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"status": status, "policy": policy, "saved": saved})
}
