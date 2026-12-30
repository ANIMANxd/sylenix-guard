// SPDX-License-Identifier: Apache-2.0
package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConsoleRuntimeIdentity(t *testing.T) {
	if _, ok := processStartTime(os.Getpid()); !ok {
		t.Skip("process identity unavailable")
	}
	dir := t.TempDir()
	body := []byte(`{"version":1,"approval":"deny","servers":{"test":{"tools":{"ticket":{"class":"read_untrusted"}}}}}`)
	body, err := normalizeDraft(body)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
	var digest string
	if _, _, _, err := loadPolicyForRun(path, true, dir, "test", true, nil, &digest); err != nil {
		t.Fatal(err)
	}
	if digest != policyFingerprint(body) {
		t.Fatal("MCP startup bytes not captured")
	}
	if _, err := parsePinnedSidecarPolicy(body, digest); err != nil {
		t.Fatal(err)
	}
	if _, err := parsePinnedSidecarPolicy(append(body, ' '), digest); err == nil {
		t.Fatal("accepted different bytes")
	}
	if err := os.WriteFile(path, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	p := runtimePolicy{"sidecar", digest, "observe", "deny", 7070}
	stop := publishRuntime(dir, "test", p)
	if state, got := runtimeStatus(dir, "test"); state != "running" || got == nil || *got != p {
		t.Fatal(state, got)
	}
	if state, _ := runtimeStatus(dir, "other"); state != "absent" {
		t.Fatal("cross-server match")
	}
	duplicate := publishRuntime(dir, "test", p)
	if state, got := runtimeStatus(dir, "test"); state != "ambiguous" || got != nil {
		t.Fatal("ambiguous result")
	}
	duplicate()
	c := localConsole{stateDir: dir, draftDir: filepath.Join(dir, "versions"), host: "127.0.0.1:8181", token: "secret"}
	root, err := c.revisionRoot(true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	id, err := saveRevision(root, body)
	if err != nil {
		t.Fatal(err)
	}
	check := func(name string, auth bool, want int) string {
		r := httptest.NewRequest("POST", "http://"+c.host+"/runtime", strings.NewReader(name))
		r.Header.Set("Origin", "http://"+c.host)
		if auth {
			r.Header.Set("Authorization", "Bearer secret")
		}
		w := httptest.NewRecorder()
		c.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(w.Code)
		}
		return w.Body.String()
	}
	check("test", false, 403)
	check("../test", true, 400)
	out := check("test", true, 200)
	if !strings.Contains(out, `"saved":true`) || strings.Contains(out, "PID") || strings.Contains(out, "ticket") || strings.Contains(out, "Started") {
		t.Fatal("bad projection")
	}
	if err := os.WriteFile(filepath.Join(c.draftDir, id+".json"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(check("test", true, 200), `"saved":true`) {
		t.Fatal("accepted modified version")
	}
	stop()
	if state, _ := runtimeStatus(dir, "test"); state != "absent" {
		t.Fatal("retained stopped instance")
	}
	binding := controlHash("test")
	raw, _ := json.Marshal(runtimeRecord{p, os.Getpid(), "different-start", binding})
	file := filepath.Join(dir, "runtime-"+binding+"-old.json")
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if state, _ := runtimeStatus(dir, "test"); state != "absent" {
		t.Fatal("PID reuse")
	}
	if err := os.WriteFile(file, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if state, _ := runtimeStatus(dir, "test"); state != "unavailable" {
		t.Fatal("accepted corrupt metadata")
	}
}
