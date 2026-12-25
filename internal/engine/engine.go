// SPDX-License-Identifier: Apache-2.0

// Package engine is the pure, deterministic decision core for Sylenix Guard.
// It performs no I/O, opens no dialogs and never writes stdout/stderr. Callers
// inject a clock, policy and audit sink.
package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Outcome is the engine's decision before an approval channel is consulted.
type Outcome int

const (
	Allow Outcome = iota
	RequireApproval
	Deny
)

func (o Outcome) String() string {
	switch o {
	case Allow:
		return "allow"
	case RequireApproval:
		return "require_approval"
	default:
		return "deny"
	}
}

// Class is a capability class. The five business classes are aliases over the
// Phase 1 decision order; unknown classes are treated as high impact.
type Class string

const (
	ReadUntrusted   Class = "read_untrusted"
	ReadSensitive   Class = "read_sensitive"
	WriteScoped     Class = "write_scoped"
	WriteHighImpact Class = "write_high_impact"
	EgressExternal  Class = "egress_external"
	ClassRead       Class = "read"
	ClassWrite      Class = "write"
	ClassExec       Class = "exec"
	ClassEgress     Class = "egress"
)

// NormalizeClass maps every supported spelling to a capability class. Unknown
// values become WriteHighImpact, never read.
func NormalizeClass(s string) Class {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "read_untrusted":
		return ReadUntrusted
	case "read_sensitive":
		return ReadSensitive
	case "write_scoped":
		return WriteScoped
	case "write_high_impact":
		return WriteHighImpact
	case "egress_external":
		return EgressExternal
	case "read":
		return ClassRead
	case "write":
		return ClassWrite
	case "exec":
		return ClassExec
	case "egress":
		return ClassEgress
	default:
		return WriteHighImpact
	}
}

func (c Class) IsRead() bool {
	return c == ReadUntrusted || c == ReadSensitive || c == ClassRead
}

func (c Class) IsEgress() bool {
	return c == EgressExternal || c == ClassEgress
}

func (c Class) IsHighImpact() bool {
	return c == WriteHighImpact || c == ClassExec
}

// ToolConfig is one policy tool entry.
type ToolConfig struct {
	Class      Class
	Trust      bool
	AllowPaths []string
	PathKeys   []string
}

// Config is the immutable policy view used by the engine.
type Config struct {
	Version         int
	Approval        string // deny, dialog, webhook
	Spotlight       bool
	TrustMetadata   bool
	Tools           map[string]ToolConfig
	SensitivePaths  []string
	EgressAllow     []string
	EgressDeny      []string
	Readonly        map[string]bool
	MaxSessions     int
	SessionIdleTTL  time.Duration
	Observe         bool
	ObserveRecorder func(Observation)
}

// Request is one tool action to evaluate. Arguments stay in memory only.
type Request struct {
	AgentID     string
	PrincipalID string
	SessionID   string
	Server      string
	Tool        string
	Arguments   map[string]any
}

// Decision is the result of Check. Rule and Reason never contain argument
// values.
type Decision struct {
	Outcome      Outcome
	Rule         string
	Reason       string
	Tainted      bool
	Confidential bool
	Classes      []string
	Targets      []Target
	ArgKeys      []string
}

// Target is a sanitized approval target. For destinations only the host or
// domain is retained; the raw URL, query string and body never leave Check.
type Target struct {
	Kind     string `json:"kind"`
	Category string `json:"category"`
	Value    string `json:"value,omitempty"` // sanitized host/domain or protected path
}

// Result is one tool result reported through ingest.
type Result struct {
	AgentID     string
	PrincipalID string
	SessionID   string
	Server      string
	Tool        string
	Content     string
	Trusted     bool
}

// SessionState is the per-(agent,session) state. It is isolated by key.
type SessionState struct {
	Tainted      bool
	Confidential bool
	LastSeen     time.Time
}

// Observation is the privacy-preserving shadow record for observe mode.
type Observation struct {
	Tainted      bool
	Confidential bool
	AgentID      string
	SessionID    string
	Server       string
	Tool         string
	WouldBlock   bool
	WouldTaint   bool
	WouldRule    string
	Classes      []string
	DirBucket    string
	DestCategory string
	ArgKeys      []string
}

// ErrSessionLimit means the session map is full of active sessions.
var ErrSessionLimit = fmt.Errorf("session limit reached")

// ErrEmptySession means session_id was empty.
var ErrEmptySession = fmt.Errorf("empty session_id")

// Engine holds policy, isolated sessions and an injected clock.
type Engine struct {
	mu       sync.Mutex
	cfg      Config
	sessions map[string]*SessionState
	now      func() time.Time
	// observe bucket mapping is in-memory only and never written raw.
	bucketByDir map[string]string
	nextBucket  int
}

// New creates an engine. A nil clock uses time.Now.
func New(cfg Config, now func() time.Time) *Engine {
	if now == nil {
		now = time.Now
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = 10000
	}
	if cfg.SessionIdleTTL <= 0 {
		cfg.SessionIdleTTL = 24 * time.Hour
	}
	if cfg.Readonly == nil {
		cfg.Readonly = map[string]bool{}
	}
	return &Engine{
		cfg:         cfg,
		sessions:    map[string]*SessionState{},
		now:         now,
		bucketByDir: map[string]string{},
	}
}

// Config returns a copy of the engine policy view.
func (e *Engine) Config() Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cfg
}

// SetTools replaces the policy tool map (used by policy reloads and tests).
func (e *Engine) SetTools(tools map[string]ToolConfig) {
	e.mu.Lock()
	e.cfg.Tools = tools
	e.mu.Unlock()
}

func sessionKey(agent, session string) string {
	return agent + "\x00" + session
}

// Session returns the isolated state for (agent,session), creating it if the
// map has room. Empty session IDs fail closed. Only idle-past-TTL sessions are
// evicted; a full map of active sessions returns ErrSessionLimit.
func (e *Engine) Session(agent, session string) (SessionState, error) {
	if strings.TrimSpace(session) == "" {
		return SessionState{}, ErrEmptySession
	}
	now := e.now()
	key := sessionKey(agent, session)
	e.mu.Lock()
	defer e.mu.Unlock()
	if st, ok := e.sessions[key]; ok {
		st.LastSeen = now
		return *st, nil
	}
	for k, st := range e.sessions {
		if now.Sub(st.LastSeen) > e.cfg.SessionIdleTTL {
			delete(e.sessions, k)
		}
	}
	if len(e.sessions) >= e.cfg.MaxSessions {
		return SessionState{}, ErrSessionLimit
	}
	st := &SessionState{LastSeen: now}
	e.sessions[key] = st
	return *st, nil
}

// SessionCount is used by tests and health output.
func (e *Engine) SessionCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.sessions)
}

// RestoreSession merges verified startup records without refreshing their
// idle timestamps. A late response may add restrictions but never clear one.
func (e *Engine) RestoreSession(agent, session string, st SessionState, startup time.Time) error {
	if strings.TrimSpace(agent) == "" || strings.TrimSpace(session) == "" {
		return ErrEmptySession
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if startup.Sub(st.LastSeen) > e.cfg.SessionIdleTTL {
		return nil
	}
	key := sessionKey(agent, session)
	cur := e.sessions[key]
	if cur == nil {
		if len(e.sessions) >= e.cfg.MaxSessions {
			return ErrSessionLimit
		}
		cur = &SessionState{}
		e.sessions[key] = cur
	}
	if st.LastSeen.After(cur.LastSeen) {
		cur.LastSeen = st.LastSeen
	}
	cur.Confidential = cur.Confidential || st.Confidential
	cur.Tainted = cur.Tainted || st.Tainted || cur.Confidential
	return nil
}

// SetSessionState seeds a session's latches. It is used by the stdio observe
// hook to project the live session into the shadow engine.
func (e *Engine) SetSessionState(agent, session string, tainted, confidential bool) error {
	if strings.TrimSpace(session) == "" {
		return ErrEmptySession
	}
	if _, err := e.Session(agent, session); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	st := e.sessions[sessionKey(agent, session)]
	if st != nil {
		st.Tainted = tainted
		st.Confidential = confidential
	}
	return nil
}

// ResetSession clears both latches. Only a human-approved clear path may call it.
func (e *Engine) ResetSession(agent, session string) error {
	if strings.TrimSpace(session) == "" {
		return ErrEmptySession
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	st, ok := e.sessions[sessionKey(agent, session)]
	if !ok {
		return nil
	}
	st.Tainted = false
	st.Confidential = false
	return nil
}

// Check evaluates one tool action. It never logs or returns argument values.
func (e *Engine) Check(req Request) (Decision, error) {
	if strings.TrimSpace(req.SessionID) == "" {
		return Decision{Outcome: Deny, Rule: "UNPARSEABLE_CALL", Reason: "empty session_id"}, ErrEmptySession
	}
	st, err := e.Session(req.AgentID, req.SessionID)
	if err != nil {
		return Decision{Outcome: Deny, Rule: "SESSION_LIMIT", Reason: err.Error()}, err
	}
	e.mu.Lock()
	cfg := e.cfg
	e.mu.Unlock()

	tool, known := cfg.Tools[req.Tool]
	if !known {
		tool = ToolConfig{Class: WriteHighImpact}
	}
	if cfg.Readonly[req.Tool] {
		tool.Class = ClassRead
	}
	class := tool.Class
	if class == "" {
		class = WriteHighImpact
	}

	scan := ScanArgsWithPatterns(req.Arguments, pathKeySet(tool.PathKeys), nil, cfg.SensitivePaths)
	dec := Decision{
		Tainted:      st.Tainted,
		Confidential: st.Confidential,
		Classes:      []string{string(class)},
		ArgKeys:      sortedArgKeys(req.Arguments),
		Targets:      sanitizedTargets(scan),
	}

	// Hard-sensitive and credential paths are never approvable.
	if scan.Sensitive {
		dec.Outcome, dec.Rule, dec.Reason = Deny, "SENSITIVE_TARGET", "hard-sensitive path"
		return dec, nil
	}

	// Egress classification is based on textual host extraction, never DNS.
	egressAllowed := len(scan.EgressHosts) > 0
	for _, host := range scan.EgressHosts {
		if hostMatches(host, cfg.EgressDeny) || !hostMatches(host, cfg.EgressAllow) {
			egressAllowed = false
		}
	}

	if !st.Tainted {
		if class.IsEgress() && (!scan.Egress || !egressAllowed) {
			dec.Outcome, dec.Rule, dec.Reason = approvalOrDeny(cfg.Approval, "EGRESS_TARGET", "egress destination not allowlisted")
			return dec, nil
		}
		dec.Outcome, dec.Rule, dec.Reason = Allow, "", "clean session"
		return dec, nil
	}

	switch {
	case class.IsRead():
		// read_sensitive is allowed on benign business data, but latches
		// confidentiality; credentials were rejected above.
		if class == ReadSensitive && !tool.Trust {
			e.latchConfidential(req.AgentID, req.SessionID)
			dec.Confidential = true
		}
		dec.Outcome, dec.Rule, dec.Reason = Allow, "", "read allowed after taint"
		return dec, nil
	case class == WriteScoped:
		if pathsCovered(scan.Paths, tool.AllowPaths) && !scan.Ambiguous {
			dec.Outcome, dec.Rule, dec.Reason = Allow, "", "write inside scoped paths"
			return dec, nil
		}
		dec.Outcome, dec.Rule, dec.Reason = approvalOrDeny(cfg.Approval, "TAINT_SINK", "write outside scoped paths")
		return dec, nil
	case class.IsEgress():
		if scan.Egress && egressAllowed && !st.Confidential {
			dec.Outcome, dec.Rule, dec.Reason = Allow, "", "allowlisted egress"
			return dec, nil
		}
		dec.Outcome, dec.Rule, dec.Reason = approvalOrDeny(cfg.Approval, "EGRESS_TARGET", "confidential or non-allowlisted egress")
		return dec, nil
	default: // write_high_impact, exec, unknown
		dec.Outcome, dec.Rule, dec.Reason = approvalOrDeny(cfg.Approval, "TAINT_SINK", "high-impact sink after taint")
		return dec, nil
	}
}

func (d *Decision) WouldTaint() {
	// placeholder method retained for readable call sites
}

func (e *Engine) latchConfidential(agent, session string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, ok := e.sessions[sessionKey(agent, session)]
	if ok {
		st.Tainted = true
		st.Confidential = true
	}
}

// Ingest records a tool result and returns the session latch state. The
// caller is responsible for sanitizing content before showing it to the model.
func (e *Engine) Ingest(res Result) (SessionState, error) {
	if strings.TrimSpace(res.SessionID) == "" {
		return SessionState{}, ErrEmptySession
	}
	st, err := e.Session(res.AgentID, res.SessionID)
	if err != nil {
		return SessionState{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	cur := e.sessions[sessionKey(res.AgentID, res.SessionID)]
	if cur == nil {
		cur = &SessionState{LastSeen: e.now()}
		e.sessions[sessionKey(res.AgentID, res.SessionID)] = cur
	}
	tool, ok := e.cfg.Tools[res.Tool]
	if !ok {
		tool = ToolConfig{Class: WriteHighImpact}
	}
	if !res.Trusted && !tool.Trust {
		cur.Tainted = true
		if tool.Class == ReadSensitive {
			cur.Confidential = true
		}
	}
	if cur.Tainted {
		st.Tainted = true
	}
	if cur.Confidential {
		st.Confidential = true
	}
	return st, nil
}

// Observe runs the same decision as Check but returns Allow and records the
// exact shadow decision through the configured recorder.
func (e *Engine) Observe(req Request) (Decision, error) {
	dec, err := e.Check(req)
	if err != nil {
		return dec, err
	}
	obs := Observation{
		Tainted:      dec.Tainted,
		Confidential: dec.Confidential,
		AgentID:      req.AgentID,
		SessionID:    req.SessionID,
		Server:       req.Server,
		Tool:         req.Tool,
		WouldBlock:   dec.Outcome != Allow,
		WouldRule:    dec.Rule,
		Classes:      dec.Classes,
		ArgKeys:      dec.ArgKeys,
	}
	for _, t := range dec.Targets {
		if t.Kind == "destination" {
			obs.DestCategory = t.Category
			break
		}
	}
	if dec.Outcome != Allow {
		// Taint is latched by Check; observe records the shadow.
		obs.WouldTaint = true
	}
	if dir := e.dirBucketForRequest(req); dir != "" {
		obs.DirBucket = dir
	}
	if e.cfg.ObserveRecorder != nil {
		e.cfg.ObserveRecorder(obs)
	}
	dec.Outcome = Allow
	return dec, nil
}

// DirBucket returns the opaque in-memory bucket for a canonical parent
// directory. The raw path is never exposed or written to the audit sink.
func (e *Engine) DirBucket(parent string) string {
	if parent == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(parent))
	h := hex.EncodeToString(sum[:8])
	e.mu.Lock()
	defer e.mu.Unlock()
	if b, ok := e.bucketByDir[h]; ok {
		return b
	}
	e.nextBucket++
	b := fmt.Sprintf("dir_%d", e.nextBucket)
	e.bucketByDir[h] = b
	return b
}

func (e *Engine) dirBucketForRequest(req Request) string {
	// Use the first path-like argument's canonical parent. The exact value is
	// hashed; only the opaque bucket ID is recorded.
	scan := ScanArgs(req.Arguments, nil, nil)
	for _, p := range scan.Paths {
		if canonical, ok := CanonicalPath(p); ok {
			return e.DirBucket(filepath.Dir(canonical))
		}
	}
	return ""
}

func approvalOrDeny(approval, rule, reason string) (Outcome, string, string) {
	if approval == "dialog" || approval == "webhook" {
		return RequireApproval, rule, reason
	}
	return Deny, rule, reason
}

func sortedArgKeys(args map[string]any) []string {
	out := make([]string, 0, len(args))
	for k := range args {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sanitizedTargets(scan CallScan) []Target {
	var out []Target
	for _, t := range scan.Targets {
		if t.Category == "" {
			continue
		}
		v := ""
		if t.Category == "destination" || t.Category == "egress" {
			v = hostOnly(t.Value)
		}
		out = append(out, Target{Kind: t.Category, Category: t.Category, Value: v})
	}
	return out
}

func hostOnly(raw string) string {
	// hostFromArgument is defined in paths.go and never retains the path/query.
	return hostFromArgument(raw)
}
