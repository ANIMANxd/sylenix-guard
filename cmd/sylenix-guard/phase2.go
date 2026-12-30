// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/ANIMANxd/sylenix-guard/internal/approval"
	"github.com/ANIMANxd/sylenix-guard/internal/audit"
	"github.com/ANIMANxd/sylenix-guard/internal/engine"
	"github.com/ANIMANxd/sylenix-guard/internal/generate"
	"github.com/ANIMANxd/sylenix-guard/internal/observe"
	"github.com/ANIMANxd/sylenix-guard/internal/policy"
	"github.com/ANIMANxd/sylenix-guard/internal/sidecar"
)

func runServeCommand(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	listen := fs.String("listen", "127.0.0.1:7070", "loopback address for the sidecar")
	socket := fs.String("socket", "", "Unix socket path (non-Windows)")
	policyPath := fs.String("policy", "", "policy file (default: <state-dir>/policy.yaml)")
	pin := fs.String("policy-sha256", "", "require this exact SHA-256 digest of the policy file before startup")
	stateDir := fs.String("state-dir", "", "state directory (default ~/.sylenix)")
	name := fs.String("name", "", "server entry to load from the policy")
	approve := fs.String("approve", "deny", "approval channel: deny | webhook")
	webhookURL := fs.String("webhook-url", "", "internal HMAC approval endpoint")
	webhookSecret := fs.String("webhook-secret-file", "", "file containing the webhook HMAC secret")
	webhookTimeout := fs.Duration("webhook-timeout", 10*time.Second, "webhook timeout")
	mode := fs.String("mode", "enforce", "enforcement mode: enforce | observe")
	maxSessions := fs.Int("max-sessions", 10000, "maximum live sessions")
	sessionTTL := fs.Duration("session-ttl", 24*time.Hour, "idle session TTL")
	auditKey := fs.String("audit-key", "", "Ed25519 private key for the local audit log")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "sylenix-guard serve: unexpected arguments")
		return 2
	}
	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	if *mode != "enforce" && *mode != "observe" {
		fmt.Fprintln(os.Stderr, "sylenix-guard serve: --mode must be enforce or observe")
		return 2
	}
	state := *stateDir
	if state == "" {
		var err error
		state, err = defaultStateDir()
		if err != nil {
			fmt.Fprintln(os.Stderr, "sylenix-guard serve:", err)
			return 2
		}
	}
	if err := os.MkdirAll(state, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, "sylenix-guard serve:", err)
		return 2
	}
	polPath := *policyPath
	if polPath == "" {
		polPath = filepath.Join(state, "policy.yaml")
	}
	data, err := os.ReadFile(polPath)
	var pol *policy.Policy
	if visited["policy-sha256"] {
		if err != nil {
			fmt.Fprintln(os.Stderr, "sylenix-guard serve: cannot read selected policy file. Check the filename and working directory")
			return 2
		}
		pol, err = parsePinnedSidecarPolicy(data, *pin)
		if err != nil {
			fmt.Fprintln(os.Stderr, "sylenix-guard serve:", err)
			return 2
		}
	} else if err == nil {
		pol, err = policy.Parse(data)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "sylenix-guard serve: policy %s: %v\n", cleanForDialog(polPath, 200), err)
		return 2
	}
	serverName, srv, err := selectSidecarServer(pol, *name)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sylenix-guard serve:", err)
		return 2
	}
	cfg := sidecarConfig(pol, srv)
	cfg.MaxSessions = *maxSessions
	cfg.SessionIdleTTL = *sessionTTL
	cfg.Observe = *mode == "observe"
	if visited["approve"] {
		cfg.Approval = *approve
	}
	var auditWriter *audit.Writer
	var auditKeyValue ed25519.PrivateKey
	if *auditKey != "" {
		auditKeyValue, err = loadPrivateKeyFile(*auditKey)
		if err != nil {
			fmt.Fprintln(os.Stderr, "sylenix-guard serve: --audit-key:", err)
			return 2
		}
	}
	auditWriter, err = audit.Open(filepath.Join(state, "audit-"+serverName+".jsonl"), auditKeyValue)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sylenix-guard serve: audit log:", err)
		return 2
	}
	defer auditWriter.Close()
	if *mode == "observe" {
		rec := &observe.Recorder{Audit: auditWriter}
		cfg.ObserveRecorder = rec.Record
	}
	eng := engine.New(cfg, time.Now)

	var approver approval.Approver = approval.Deny{}
	if *approve == "webhook" {
		if visited["webhook-secret-file"] && strings.TrimSpace(*webhookSecret) == "" {
			fmt.Fprintln(os.Stderr, "sylenix-guard serve: provide a non-empty --webhook-secret-file path")
			return 2
		}
		if strings.TrimSpace(*webhookURL) == "" {
			fmt.Fprintln(os.Stderr, "sylenix-guard serve: --approve webhook needs --webhook-url")
			return 2
		}
		secret, err := readWebhookSecret(*webhookSecret)
		if err != nil {
			fmt.Fprintln(os.Stderr, "sylenix-guard serve:", err)
			return 2
		}
		wh, err := approval.NewWebhook(approval.WebhookConfig{
			URL: *webhookURL, Secret: secret, Timeout: *webhookTimeout,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "sylenix-guard serve:", err)
			return 2
		}
		approver = wh
	} else if *approve != "deny" {
		fmt.Fprintln(os.Stderr, "sylenix-guard serve: --approve must be deny or webhook")
		return 2
	}

	sc, err := sidecar.New(sidecar.Config{
		Engine: eng, Approver: approver, Audit: auditWriter, Version: version, Mode: *mode, Now: time.Now,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "sylenix-guard serve:", err)
		return 2
	}

	var ln net.Listener
	if *socket != "" {
		// Go supports AF_UNIX on modern Windows; the same path is used instead
		// of a separate named-pipe transport.
		_ = os.Remove(*socket)
		ln, err = net.Listen("unix", *socket)
		if err == nil {
			_ = os.Chmod(*socket, 0o600)
		}
	} else {
		var addr string
		addr, err = normalizeListenAddr(*listen)
		if err != nil {
			fmt.Fprintln(os.Stderr, "sylenix-guard serve:", err)
			return 2
		}
		host, _, _ := net.SplitHostPort(addr)
		if !isLoopbackHost(host) {
			fmt.Fprintln(os.Stderr, "sylenix-guard serve: --listen must be a loopback address")
			return 2
		}
		ln, err = net.Listen("tcp", addr)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sylenix-guard serve: cannot listen:", err)
		return 1
	}
	defer ln.Close()
	defer publishRuntime(state, serverName, runtimePolicy{"sidecar", policyFingerprint(data), *mode, *approve, runtimePort(ln)})()
	if *mode == "observe" {
		alert("observe mode: live calls are not blocked")
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := sc.Serve(ctx, ln); err != nil {
		fmt.Fprintln(os.Stderr, "sylenix-guard serve:", err)
		return 1
	}
	return 0
}

func selectSidecarServer(pol *policy.Policy, name string) (string, policy.Server, error) {
	if len(pol.Servers) == 0 {
		return "", policy.Server{}, fmt.Errorf("policy has no servers")
	}
	if name != "" {
		srv, ok := pol.Servers[name]
		if !ok {
			return "", policy.Server{}, fmt.Errorf("policy has no server %q", name)
		}
		return name, srv, nil
	}
	if len(pol.Servers) == 1 {
		for n, srv := range pol.Servers {
			return n, srv, nil
		}
	}
	names := make([]string, 0, len(pol.Servers))
	for n := range pol.Servers {
		names = append(names, n)
	}
	sort.Strings(names)
	return names[0], pol.Servers[names[0]], nil
}

func readWebhookSecret(path string) ([]byte, error) {
	var raw []byte
	var err error
	if path != "" {
		raw, err = os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("cannot read webhook secret: %w", err)
		}
	} else {
		raw = []byte(os.Getenv("SYLENIX_WEBHOOK_SECRET"))
	}
	raw = []byte(strings.TrimRight(string(raw), "\r\n"))
	if len(raw) == 0 {
		return nil, fmt.Errorf("webhook secret is required")
	}
	return raw, nil
}

func runAuditCommand(args []string) int {
	if len(args) == 0 || args[0] != "verify" {
		fmt.Fprintln(os.Stderr, "usage: sylenix-guard audit verify --file PATH [--pubkey PATH] [--allow-legacy]")
		return 2
	}
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	file := fs.String("file", "", "audit JSONL path")
	pubPath := fs.String("pubkey", "", "optional Ed25519 public key")
	allowLegacy := fs.Bool("allow-legacy", false, "inspect an unchained Phase 1 file")
	if err := fs.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || *file == "" {
		fmt.Fprintln(os.Stderr, "sylenix-guard audit verify: --file is required")
		return 2
	}
	if *allowLegacy && !auditIsLegacy(*file) {
		fmt.Fprintln(os.Stderr, "sylenix-guard audit verify: --allow-legacy is only valid for an unchained file")
		return 2
	}
	if *allowLegacy {
		fmt.Println("audit file is legacy/unchained; inspection only")
		return 0
	}
	var pub []byte
	if *pubPath != "" {
		key, err := loadPublicKeyFile(*pubPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "sylenix-guard audit verify:", err)
			return 2
		}
		pub = key
	}
	if err := audit.Verify(*file, pub); err != nil {
		fmt.Fprintln(os.Stderr, "sylenix-guard audit verify:", err)
		return 1
	}
	fmt.Printf("audit chain valid: %s\n", cleanForDialog(*file, 240))
	return 0
}

func auditIsLegacy(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) != nil {
			return false
		}
		_, hasSeq := rec["seq"]
		return !hasSeq
	}
	return false
}

func runPolicyGenerateCommand(args []string) int {
	fs := flag.NewFlagSet("policy generate", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	from := fs.String("from-audit", "", "audit JSONL path")
	out := fs.String("out", "", "output draft policy path (default stdout)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || *from == "" {
		fmt.Fprintln(os.Stderr, "sylenix-guard policy generate: --from-audit is required")
		return 2
	}
	data, err := generate.Draft(*from)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sylenix-guard policy generate:", err)
		return 2
	}
	if _, err := policy.Parse(data); err != nil {
		fmt.Fprintln(os.Stderr, "sylenix-guard policy generate: generated policy is invalid:", err)
		return 2
	}
	if *out == "" {
		_, _ = os.Stdout.Write(data)
		return 0
	}
	if err := os.WriteFile(*out, data, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "sylenix-guard policy generate:", err)
		return 2
	}
	return 0
}

// askApproval dispatches the configured human channel. Dialog stays local;
// webhook is a signed internal HTTP call and is fail-closed.
func (g *Guard) askApproval(pol *policyState, tool string, args map[string]any, scan callScan, origin, scopeNote string) (string, string) {
	if pol == nil {
		return "deny", "no policy"
	}
	switch pol.approve {
	case "dialog":
		return askHuman(tool, args, scan, origin, scopeNote)
	case "webhook":
		allowed, note := g.askWebhook(tool, args, scan)
		if allowed {
			return "once", note
		}
		return "deny", note
	default:
		return "deny", "approval disabled"
	}
}

func (g *Guard) askWebhook(tool string, args map[string]any, scan callScan) (bool, string) {
	wh, err := g.webhookClient()
	if err != nil {
		return false, "webhook unavailable"
	}
	raw, _ := json.Marshal(args)
	sum := sha256.Sum256(append(append([]byte(tool), 0), raw...))
	requestID, _ := randomHex(8)
	var targets []engine.Target
	for _, t := range scan.targets {
		kind := t.category
		value := ""
		if kind == "" {
			if isURLValue(t.value) || hasEgressScheme(t.value) || isHostPort(t.value) || isIPAddress(t.value) {
				kind = "destination"
				value = hostFromArgument(t.value)
			} else {
				continue
			}
		} else {
			value = cleanForDialog(t.value, 300)
		}
		targets = append(targets, engine.Target{Kind: kind, Category: kind, Value: value})
	}
	ctx, cancel := context.WithTimeout(context.Background(), g.webhookTimeout)
	defer cancel()
	allowed, _, err := wh.Approve(ctx, approval.Request{
		RequestID:   requestID,
		AgentID:     "guard",
		PrincipalID: osUser(),
		SessionID:   g.sessionKey,
		Server:      g.name,
		Tool:        tool,
		ActionHash:  hex.EncodeToString(sum[:]),
		Targets:     targets,
		ArgKeys:     argKeys(args),
		ExpiresAt:   time.Now().Add(60 * time.Second).UTC().Format(time.RFC3339),
	})
	if err != nil {
		return false, "webhook denied or unavailable"
	}
	return allowed, "webhook"
}

func (g *Guard) webhookClient() (*approval.Webhook, error) {
	g.webhookMu.Lock()
	defer g.webhookMu.Unlock()
	if g.webhookApprover != nil {
		return g.webhookApprover, nil
	}
	if g.webhookURL == "" {
		return nil, fmt.Errorf("webhook URL is not configured")
	}
	if len(g.webhookSecret) == 0 {
		raw, err := readWebhookSecret("")
		if err != nil {
			return nil, err
		}
		g.webhookSecret = raw
	}
	wh, err := approval.NewWebhook(approval.WebhookConfig{
		URL: g.webhookURL, Secret: g.webhookSecret, Timeout: g.webhookTimeout,
	})
	if err != nil {
		return nil, err
	}
	g.webhookApprover = wh
	return wh, nil
}

// --- stdio/HTTP observe-mode hook ---

func (g *Guard) recordObserveTool(tool string, args map[string]any, quarantined bool) {
	if g.chain == nil && g.log == nil {
		return
	}
	if quarantined {
		rec := &observe.Recorder{Audit: g.chain}
		tainted, _ := g.taintState()
		rec.Record(engine.Observation{
			AgentID: "guard", SessionID: g.sessionKey, Server: g.name, Tool: tool,
			WouldBlock: true, WouldTaint: tainted, WouldRule: "MANIFEST_QUARANTINE",
			ArgKeys: argKeys(args),
		})
		return
	}
	g.observeMu.Lock()
	if g.observeEng == nil {
		pol := g.currentPolicy()
		cfg := engine.Config{
			Approval:       g.approve,
			Tools:          map[string]engine.ToolConfig{},
			EgressAllow:    sortedKeys(pol.egressAllow),
			EgressDeny:     sortedKeys(pol.egressDeny),
			SensitivePaths: currentSensitivePatterns(),
			Observe:        true,
		}
		for tool := range pol.readonly {
			cfg.Tools[tool] = engine.ToolConfig{
				Class: engine.ClassRead,
				Trust: pol.trust[tool],
			}
		}
		for tool, class := range pol.classes {
			tc := engine.ToolConfig{
				Class: engine.NormalizeClass(class),
				Trust: pol.trust[tool],
			}
			if keys := pol.toolPathKeys[tool]; len(keys) > 0 {
				tc.PathKeys = sortedKeys(keys)
			}
			for _, rule := range pol.scratch {
				if rule.tool == "" || rule.tool == tool {
					tc.AllowPaths = append(tc.AllowPaths, rule.dir)
				}
			}
			if stored := sortedKeys(pol.localStoredKeys[tool]); len(stored) > 0 && len(tc.AllowPaths) > 0 && tc.Class == engine.ClassWrite {
				tc.Class = engine.WriteScoped
				tc.LocalStoredKeys = stored
			}
			cfg.Tools[tool] = tc
		}
		rec := &observe.Recorder{Audit: g.chain}
		cfg.ObserveRecorder = rec.Record
		g.observeEng = engine.New(cfg, time.Now)
	}
	eng := g.observeEng
	g.observeMu.Unlock()
	tainted, _ := g.taintState()
	_ = eng.SetSessionState("guard", g.sessionKey, tainted, false)
	if quarantined {
		dec, _ := eng.Check(engine.Request{AgentID: "guard", SessionID: g.sessionKey, Server: g.name, Tool: tool, Arguments: args})
		_ = dec
		_ = eng.SetSessionState("guard", g.sessionKey, tainted, false)
	}
	_, _ = eng.Observe(engine.Request{AgentID: "guard", SessionID: g.sessionKey, Server: g.name, Tool: tool, Arguments: args})
}

func (g *Guard) recordObserveResult(tool string) {
	g.observeMu.Lock()
	eng := g.observeEng
	g.observeMu.Unlock()
	if eng == nil {
		return
	}
	tainted, _ := g.taintState()
	_, _ = eng.Ingest(engine.Result{AgentID: "guard", SessionID: g.sessionKey, Server: g.name, Tool: tool})
	_ = eng.SetSessionState("guard", g.sessionKey, tainted, false)
}

func sidecarConfig(pol *policy.Policy, srv policy.Server) engine.Config {
	cfg := engine.Config{
		Version:        pol.Version,
		Approval:       pol.Approval,
		TrustMetadata:  srv.TrustMetadata,
		Tools:          map[string]engine.ToolConfig{},
		SensitivePaths: append([]string(nil), pol.SensitivePaths...),
	}
	if cfg.Approval == "" {
		cfg.Approval = "deny"
	}
	if pol.Egress != nil {
		cfg.EgressAllow = append([]string(nil), pol.Egress.AllowHosts...)
		cfg.EgressDeny = append([]string(nil), pol.Egress.DenyHosts...)
	}
	for tname, tool := range srv.Tools {
		cfg.Tools[tname] = engine.ToolConfig{
			Class:           engine.NormalizeClass(tool.Class),
			Trust:           tool.Trust,
			AllowPaths:      append([]string(nil), tool.AllowPaths...),
			PathKeys:        append([]string(nil), tool.PathKeys...),
			LocalStoredKeys: append([]string(nil), tool.LocalStoredKeys...),
		}
	}

	return cfg
}

// Parse the same bytes that were checked, even if the file is replaced.
func parsePinnedSidecarPolicy(data []byte, expected string) (*policy.Policy, error) {
	if len(expected) != sha256.Size*2 {
		return nil, fmt.Errorf("invalid --policy-sha256 fingerprint")
	}
	sum := sha256.Sum256(data)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), expected) {
		return nil, fmt.Errorf("policy fingerprint mismatch. Check the selected file before launching")
	}
	pol, err := policy.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("invalid Sidecar policy file")
	}
	return pol, nil
}
