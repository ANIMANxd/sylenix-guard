// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ANIMANxd/sylenix-guard/internal/audit"
	"github.com/ANIMANxd/sylenix-guard/internal/policy"
	"github.com/ANIMANxd/sylenix-guard/sdk"
)

//go:embed console/*
var consoleFiles embed.FS

type localConsole struct {
	host, token, path          string
	stateDir, draftDir, binary string
	prefPath                   string
	key                        ed25519.PublicKey
	mu                         sync.Mutex
	last                       os.FileInfo
	cache                      []byte
	registry                   registryImport
	clientMu                   sync.Mutex
	clientPlans                map[string]consoleClientPlan
}

func runConsole(args []string) int {
	fs := flag.NewFlagSet("console", flag.ContinueOnError)
	path := fs.String("audit", "", "follow one local audit JSONL file")
	key := fs.String("pubkey", "", "Ed25519 audit public key (optional)")
	noOpen := fs.Bool("no-open", false, "print the private link without opening a browser")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return 0
	} else if err != nil || fs.NArg() != 0 {
		return 2
	}
	c := &localConsole{path: *path}
	c.binary, _ = os.Executable()
	if dir, e := os.UserConfigDir(); e == nil {
		c.draftDir = filepath.Join(dir, "sylenix-guard", "console-drafts")
		c.prefPath = filepath.Join(dir, "sylenix-guard", "console-preferences.json")
	}
	if c.path == "" {
		c.stateDir, _ = defaultStateDir()
	}
	if *key != "" {
		k, err := policy.LoadPublicKey(*key)
		if err != nil {
			fmt.Fprintln(os.Stderr, "Cannot load audit public key")
			return 2
		}
		c.key = k
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer ln.Close()
	c.host = ln.Addr().String()
	var b [32]byte
	if _, err = rand.Read(b[:]); err != nil {
		return 1
	}
	c.token = hex.EncodeToString(b[:])
	link := "http://" + c.host + "/#" + c.token
	fmt.Fprintln(os.Stderr, "Guard console • private local link • Ctrl+C to stop\n"+link)
	if !*noOpen {
		var cmd *exec.Cmd
		switch runtime.GOOS {
		case "windows":
			cmd = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", link)
		case "darwin":
			cmd = exec.Command("open", link)
		default:
			cmd = exec.Command("xdg-open", link)
		}
		if cmd.Start() == nil {
			go cmd.Wait()
		}
	}
	srv := http.Server{Handler: c, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	if err := srv.Serve(ln); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func (c *localConsole) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	if r.Host != c.host {
		http.Error(w, "Invalid host", 403)
		return
	}
	if r.Method == "GET" {
		if r.URL.Path == "/sdk/python/sylenix_guard.py" || r.URL.Path == "/sdk/ts/sylenix_guard.ts" {
			body, err := sdk.Clients.ReadFile(strings.TrimPrefix(r.URL.Path, "/sdk/"))
			if err != nil {
				http.NotFound(w, r)
				return
			}
			h.Set("Content-Type", "application/octet-stream")
			h.Set("Content-Disposition", "attachment; filename="+filepath.Base(r.URL.Path))
			w.Write(body)
			return
		}
		mime := map[string]string{
			"/hermes.png": "image/png", "/claude.svg": "image/svg+xml", "/cursor.svg": "image/svg+xml",
			"/onboarding.js":   "text/javascript; charset=utf-8",
			"/integrations.js": "text/javascript; charset=utf-8",
			"/":                "text/html; charset=utf-8", "/app.js": "text/javascript; charset=utf-8",
			"/style.css": "text/css; charset=utf-8", "/Geist.woff2": "font/woff2",
			"/GeistMono.woff2": "font/woff2", "/OFL.txt": "text/plain; charset=utf-8",
			"/actions.js":   "text/javascript; charset=utf-8",
			"/replay.js":    "text/javascript; charset=utf-8",
			"/launch.js":    "text/javascript; charset=utf-8",
			"/workspace.js": "text/javascript; charset=utf-8",
			"/connect.js":   "text/javascript; charset=utf-8",
			"/monitor.js":   "text/javascript; charset=utf-8",
			"/insights.js":  "text/javascript; charset=utf-8",
			"/settings.js":  "text/javascript; charset=utf-8",
		}[r.URL.Path]
		if mime == "" {
			http.NotFound(w, r)
			return
		}
		path := r.URL.Path
		if path == "/" {
			path = "/index.html"
		}
		data, _ := consoleFiles.ReadFile("console" + path)
		h.Set("Content-Type", mime)
		w.Write(data)
		return
	}
	if r.URL.Path == "/registry/import" {
		c.registry.receive(w, r)
		return
	}
	if r.Method != "POST" || r.Header.Get("Origin") != "http://"+c.host || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+c.token)) != 1 {
		http.Error(w, "Reopen the private link printed by Guard.", 403)
		return
	}
	h.Set("Content-Type", "application/json")
	explorer, problem := newExplorerScan(r)
	if problem != nil {
		http.Error(w, "Invalid explorer request.", 400)
		return
	}
	var result []byte
	var err error
	switch r.URL.Path {
	case "/preferences", "/preferences/save", "/preferences/reset":
		c.preferences(w, r)
		return
	case "/versions", "/versions/save", "/versions/read":
		c.revisions(w, r)
		return
	case "/registry/start", "/registry/read", "/registry/cancel":
		c.registry.manage(w, r)
		return
	case "/example":
		body, e := consoleFiles.ReadFile("console/example.jsonl")
		if e != nil {
			http.Error(w, "Example unavailable", 500)
			return
		}
		// This bundled synthetic trace is independent of the operator's key.
		result, err = (&localConsole{}).scan(bytes.NewReader(body), explorer)
	case "/integration":
		body, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 80))
		home, problem := os.UserHomeDir()
		if e != nil || problem != nil || clientConfig(home, string(body)) == "" || c.binary == "" {
			http.Error(w, "Invalid client", 400)
			return
		}
		result, err = c.previewIntegration(home, string(body))
	case "/integration/permissions":
		raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
		home, problem := os.UserHomeDir()
		if e != nil || problem != nil {
			http.Error(w, "Invalid permission request.", 400)
			return
		}
		ok, reason := c.changePermissionsResult(home, raw)
		if !ok {
			http.Error(w, reason, 409)
			return
		}
		result = []byte(`{"updated":true}`)
	case "/integration/apply":
		key, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 64))
		home, problem := os.UserHomeDir()
		if e != nil || problem != nil || len(key) != 64 || !c.applyIntegration(home, string(key)) {
			http.Error(w, "Scan again and check the settings file.", 409)
			return
		}
		result = []byte(`{"updated":true}`)
	case "/runtime":
		c.runtime(w, r)
		return
	case "/status":
		boundName := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(c.path), "audit-"), ".jsonl")
		if !consoleName.MatchString(boundName) || filepath.Base(c.path) != "audit-"+boundName+".jsonl" {
			boundName = ""
		}
		result, _ = json.Marshal(map[string]any{"boundName": boundName, "follow": c.path != "", "signed": c.key != nil, "version": version, "binary": c.binary, "canWatch": c.stateDir != "" && c.path == "", "sidecarPort": suggestPort(7070), "proxyPort": suggestPort(8080)})
	case "/watch":
		name, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 64))
		if e != nil || c.path != "" || c.stateDir == "" || !consoleName.Match(name) {
			http.Error(w, "Choose a simple server name in an unbound console.", 400)
			return
		}
		result, err = c.snapshot(filepath.Join(c.stateDir, "audit-"+string(name)+".jsonl"), r.Header.Get("X-Reverify") == "1", true, explorer)
	case "/follow":
		result, err = c.snapshot(c.path, r.Header.Get("X-Reverify") == "1", false, explorer)
	case "/verify":
		result, err = c.scan(http.MaxBytesReader(w, r.Body, 32<<20), explorer)
	case "/simulate":
		data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 512<<10))
		if e != nil {
			http.Error(w, "Simulation exceeds 512 KiB.", 413)
			return
		}
		result, e = simulateDraft(data)
		if e != nil {
			http.Error(w, "Check your policy, server and steps. Use JSON objects for arguments and a Sidecar approval channel (deny or webhook).", 400)
			return
		}
	case "/policy":
		data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
		if e != nil {
			http.Error(w, "Policy exceeds 256 KiB.", 413)
			return
		}
		result, e = normalizeDraft(data)
		if e != nil {
			http.Error(w, e.Error(), 400)
			return
		}
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "No verified snapshot. Check the file, chain, size and public key.", 422)
		return
	}
	w.Write(result)
}

// A suggestion only. The actual listener must still bind successfully.
// Never probe an existing service with requests or agent data.
func suggestPort(preferred int) int {
	for _, port := range []int{preferred, 0} {
		ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err == nil {
			assigned := ln.Addr().(*net.TCPAddr).Port
			ln.Close()
			return assigned
		}
	}
	return 0
}

var consoleName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

func (c *localConsole) follow(force bool) ([]byte, error) {
	return c.snapshot(c.path, force, false, nil)
}

// Cache unchanged files between polls. Explicit verification always rescans.
func (c *localConsole) snapshot(path string, force, waiting bool, explorer *explorerScan) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if waiting {
		dir, err := os.Lstat(c.stateDir)
		if errors.Is(err, os.ErrNotExist) {
			return []byte(`{"waiting":true}`), nil
		}
		if err != nil || !dir.IsDir() {
			return nil, errors.New("invalid state directory")
		}
	}
	info, err := os.Lstat(path)
	if waiting && (errors.Is(err, os.ErrNotExist) || err == nil && info.Mode().IsRegular() && info.Size() == 0) {
		return []byte(`{"waiting":true}`), nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("unavailable")
	}
	if explorer == nil && !force && c.last != nil && os.SameFile(c.last, info) && c.last.Size() == info.Size() && c.last.ModTime().Equal(info.ModTime()) {
		return c.cache, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if opened, e := f.Stat(); e != nil || !os.SameFile(info, opened) {
		return nil, errors.New("audit changed during open")
	}
	data, err := c.scan(io.LimitReader(f, info.Size()), explorer)
	if explorer != nil && err == nil {
		return data, nil
	}
	if err == nil {
		c.last, c.cache = info, data
	} else {
		c.last, c.cache = nil, nil
	}
	return data, err
}

type consoleEvent struct {
	Session                           string
	Capability                        string
	Seq                               int
	Time, Event, Tool, Decision, Rule string
	Tainted, Confidential             bool
}

// Session labels live only for this console process. No raw identifiers cross
// the browser boundary, and missing IDs never imply a shared session.
var consoleSessionKey = sync.OnceValue(func() []byte {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		panic("console session key unavailable")
	}
	return key[:]
})

func consoleSession(rec audit.Record) string {
	agent, _ := rec["agent_id"].(string)
	session, _ := rec["session_id"].(string)
	if agent == "" || session == "" {
		return ""
	}
	mac := hmac.New(sha256.New, consoleSessionKey())
	_ = json.NewEncoder(mac).Encode([2]string{agent, session})
	return hex.EncodeToString(mac.Sum(nil)[:10])
}

type consoleTool struct {
	Name                string
	Listed, Quarantined bool
	Calls               int
	Last                consoleEvent
}

func (c *localConsole) inspect(r io.Reader) ([]byte, error) {
	return c.scan(r, nil)
}
func (c *localConsole) scan(r io.Reader, explorer *explorerScan) ([]byte, error) {
	const limit = 500
	var ring [limit]consoleEvent
	tools := make(map[string]*consoleTool)
	truncated := false
	count := 0
	err := audit.VisitVerified(r, c.key, func(rec audit.Record) error {
		field := func(key string) string {
			s, _ := rec[key].(string)
			if len(s) > 160 {
				return "…"
			}
			return s
		}
		e := consoleEvent{Seq: count + 1, Time: field("ts"), Event: field("event"), Tool: field("tool"), Rule: field("rule"), Decision: field("decision"), Tainted: rec["tainted"] == true, Confidential: rec["confidential"] == true}
		e.Session = consoleSession(rec)
		// Only expose a single known policy class. Never forward arbitrary metadata.
		if classes, ok := rec["classes"].([]any); ok && len(classes) == 1 {
			switch class, _ := classes[0].(string); class {
			case "read_untrusted", "read_sensitive", "write_scoped", "write_high_impact", "egress_external", "read", "write", "exec", "egress":
				e.Capability = class
			}
		}
		if e.Event == "allow" && e.Decision == "" {
			e.Decision = "allow"
		}
		if e.Event == "block" {
			e.Decision = "deny"
		}
		if e.Event == "observe" {
			e.Rule = field("would_rule")
			e.Decision = "observe"
			if rec["would_block"] == true {
				e.Decision = "would block"
			}
		}
		if explorer != nil {
			_, taintKnown := rec["tainted"].(bool)
			_, confKnown := rec["confidential"].(bool)
			switch explorer.id {
			case "approvals":
				explorer.approvals.visit(e, field("approval_ref"), field("channel"))
			case "insights":
				explorer.insights.visit(rec, e, taintKnown, confKnown)
			default:
				explorer.visit(e, taintKnown, confKnown)
			}
			count++
			return nil
		}
		// Fold discovery over the verified stream, independently of the event window.
		listed := e.Event == "tool_pinned" || e.Event == "tool_quarantined" || e.Event == "tool_listed"
		call := e.Event == "check" || e.Event == "allow" || e.Event == "block" || e.Event == "observe"
		if (listed || call) && e.Tool != "" {
			t := tools[e.Tool]
			if e.Tool == "…" || t == nil && len(tools) >= 4096 {
				truncated = true
			} else {
				if t == nil {
					t = &consoleTool{Name: e.Tool}
					tools[e.Tool] = t
				}
				if listed {
					t.Listed = true
					t.Quarantined = t.Quarantined || e.Event == "tool_quarantined"
				}
				if call {
					t.Calls++
				}
				if call || t.Calls == 0 {
					t.Last = e
				}
			}
		}
		ring[count%limit] = e
		count++
		return nil
	})
	if err != nil {
		return nil, err
	}
	if explorer != nil {
		switch explorer.id {
		case "approvals":
			return json.Marshal(explorer.approvals)
		case "insights":
			return explorer.insights.result(count)
		default:
			return explorer.result(count)
		}
	}
	events := make([]consoleEvent, 0, min(count, limit))
	for i := count - 1; i >= max(0, count-limit); i-- {
		events = append(events, ring[i%limit])
	}
	inventory := make([]*consoleTool, 0, len(tools))
	for _, t := range tools {
		inventory = append(inventory, t)
	}
	sort.Slice(inventory, func(i, j int) bool { return inventory[i].Name < inventory[j].Name })
	return json.Marshal(map[string]any{"events": events, "count": count, "tools": inventory, "truncated": truncated})
}

type consoleClientPlan struct {
	version string
	native  string
	client  string
	route   clientRoute
	expires time.Time
}

// Only the most recent scan for each supported client is actionable.
// Keep the file fingerprint server-side and consume the entire scan on use.
func (c *localConsole) previewIntegration(home, id string) ([]byte, error) {
	c.clientMu.Lock()
	defer c.clientMu.Unlock()
	if c.clientPlans == nil {
		c.clientPlans = make(map[string]consoleClientPlan)
	}
	for key, p := range c.clientPlans {
		if p.client == id || (strings.HasPrefix(id, "hermes") && strings.HasPrefix(p.client, "hermes")) {
			delete(c.clientPlans, key)
		}
	}
	scan := previewClient(home, id, c.binary)
	if id == "hermes" || strings.HasPrefix(id, "hermes:") {
		scan.Profiles = hermesProfiles(home)
	}
	for i, r := range scan.Routes {
		if r.Action == "" {
			continue
		}
		key, err := randomHex(32)
		if err != nil {
			return nil, err
		}
		c.clientPlans[key] = consoleClientPlan{client: id, route: r, expires: time.Now().Add(5 * time.Minute)}
		scan.Routes[i].Pin = key
	}
	instance, err := randomHex(12)
	if err != nil {
		return nil, err
	}
	if edit, ok := nativeSettings(home, id, c.binary, instance); ok {
		key, err := randomHex(32)
		if err != nil {
			return nil, err
		}
		version := ""
		if edit.route.Action == "disconnect" {
			edit.route.Permissions, version = readPermissions(edit.route.Audit)
		}
		c.clientPlans[key] = consoleClientPlan{version: version, native: instance, client: id, route: clientRoute{Pin: edit.route.Pin}, expires: time.Now().Add(5 * time.Minute)}
		scan.Native = edit.route
		scan.Native.Pin = key
	} else if edit.path == "" {
		scan.Native.Reason = "Open the app once to create its local profile, then scan again."
	} else {
		scan.Native.Reason = "Settings need manual review. Check for existing hooks, modified settings or an unsupported installation path."
	}
	return json.Marshal(scan)
}

func (c *localConsole) applyIntegration(home, key string) bool {
	c.clientMu.Lock()
	defer c.clientMu.Unlock()
	plan, ok := c.clientPlans[key]
	if !ok {
		return false
	}
	for k, p := range c.clientPlans {
		if p.client == plan.client {
			delete(c.clientPlans, k)
		}
	}
	r := plan.route
	if plan.native != "" {
		return time.Now().Before(plan.expires) && applyNative(home, plan.client, c.binary, plan.native, r.Pin)
	}
	return time.Now().Before(plan.expires) && applyClient(home, c.binary, plan.client, r.Name, r.Action, r.Pin) == nil
}
