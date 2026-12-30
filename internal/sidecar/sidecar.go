// SPDX-License-Identifier: Apache-2.0

// Package sidecar implements the local /v1/check, /v1/ingest and /v1/health API.
package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/ANIMANxd/sylenix-guard/internal/approval"
	"github.com/ANIMANxd/sylenix-guard/internal/audit"
	"github.com/ANIMANxd/sylenix-guard/internal/engine"
)

const maxBody = 1 << 20
const maxIngest = 256 << 10

// Config configures the sidecar.
type Config struct {
	Engine   *engine.Engine
	Approver approval.Approver
	Audit    *audit.Writer
	Version  string
	Mode     string
	Now      func() time.Time
}

// Server is the local sidecar HTTP server.
type Server struct {
	cfg     Config
	started time.Time
}

// New creates a sidecar server.
func New(cfg Config) (*Server, error) {
	if cfg.Engine == nil {
		return nil, fmt.Errorf("engine is required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Mode == "" {
		cfg.Mode = "enforce"
	}
	started := cfg.Now()
	if cfg.Audit != nil {
		err := cfg.Audit.Replay(func(rec audit.Record) error {
			switch rec["event"] {
			case "check", "ingest", "observe":
			default:
				return nil
			}
			agent, _ := rec["agent_id"].(string)
			session, _ := rec["session_id"].(string)
			raw, _ := rec["ts"].(string)
			ts, err := time.Parse(time.RFC3339Nano, raw)
			if err != nil {
				return fmt.Errorf("invalid session timestamp")
			}
			taint, okT := rec["tainted"].(bool)
			conf, okC := rec["confidential"].(bool)
			if !okT || !okC {
				if rec["event"] != "observe" {
					return fmt.Errorf("missing session state")
				}
				// Older observations omitted both latches. Never infer a clean session.
				taint, conf = true, true
			}
			return cfg.Engine.RestoreSession(agent, session, engine.SessionState{
				Tainted: taint, Confidential: conf, LastSeen: ts,
			}, started)
		})
		if err != nil {
			return nil, fmt.Errorf("audit log recovery: %w", err)
		}
	}
	return &Server{cfg: cfg, started: started}, nil
}

// Handler returns the HTTP handler. It is useful for tests.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/health", s.health)
	mux.HandleFunc("/v1/check", s.check)
	mux.HandleFunc("/v1/ingest", s.ingest)
	return mux
}

// Serve serves on ln until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
		return nil
	case err := <-errCh:
		if err == http.ErrServerClosed {
			return nil
		}
		return err
	}
}

type checkRequest struct {
	AgentID     string         `json:"agent_id"`
	PrincipalID string         `json:"principal_id"`
	SessionID   string         `json:"session_id"`
	Server      string         `json:"server"`
	Tool        string         `json:"tool"`
	Arguments   map[string]any `json:"arguments"`
}

type decisionResponse struct {
	Decision     string   `json:"decision"`
	Rule         string   `json:"rule,omitempty"`
	Reason       string   `json:"reason,omitempty"`
	Tainted      bool     `json:"tainted"`
	Confidential bool     `json:"confidential"`
	Classes      []string `json:"classes,omitempty"`
	ApprovalID   any      `json:"approval_id"`
}

type ingestRequest struct {
	AgentID     string `json:"agent_id"`
	PrincipalID string `json:"principal_id"`
	SessionID   string `json:"session_id"`
	Server      string `json:"server"`
	Tool        string `json:"tool"`
	Content     string `json:"content"`
	ContentType string `json:"content_type"`
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "ok",
		"version":  s.cfg.Version,
		"mode":     s.cfg.Mode,
		"uptime_s": int64(s.cfg.Now().Sub(s.started).Seconds()),
	})
}

func (s *Server) check(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeDecision(w, http.StatusMethodNotAllowed, decisionResponse{Decision: "deny", Rule: "METHOD_NOT_ALLOWED", Reason: "method not allowed"})
		return
	}
	var req checkRequest
	if err := decodeStrict(r.Body, &req); err != nil {
		writeDecision(w, http.StatusBadRequest, decisionResponse{Decision: "deny", Rule: "UNPARSEABLE_CALL", Reason: "invalid request body"})
		return
	}
	if strings.TrimSpace(req.SessionID) == "" {
		writeDecision(w, http.StatusBadRequest, decisionResponse{Decision: "deny", Rule: "UNPARSEABLE_CALL", Reason: "empty session_id"})
		return
	}
	if strings.TrimSpace(req.AgentID) == "" || strings.TrimSpace(req.Tool) == "" {
		writeDecision(w, http.StatusBadRequest, decisionResponse{Decision: "deny", Rule: "UNPARSEABLE_CALL", Reason: "agent_id and tool are required"})
		return
	}
	ereq := engine.Request{
		AgentID:     req.AgentID,
		PrincipalID: req.PrincipalID,
		SessionID:   req.SessionID,
		Server:      req.Server,
		Tool:        req.Tool,
		Arguments:   req.Arguments,
	}
	var dec engine.Decision
	var err error
	if s.cfg.Mode == "observe" {
		dec, err = s.cfg.Engine.Observe(ereq)
	} else {
		dec, err = s.cfg.Engine.Check(ereq)
	}
	if err != nil {
		status := http.StatusBadRequest
		if err == engine.ErrSessionLimit {
			status = http.StatusServiceUnavailable
		}
		rule := "UNPARSEABLE_CALL"
		if err == engine.ErrSessionLimit {
			rule = "SESSION_LIMIT"
		}
		writeDecision(w, status, decisionResponse{Decision: "deny", Rule: rule, Reason: err.Error()})
		return
	}
	resp := decisionResponse{
		Decision:     "deny",
		Rule:         dec.Rule,
		Reason:       dec.Reason,
		Tainted:      dec.Tainted,
		Confidential: dec.Confidential,
		Classes:      dec.Classes,
	}
	var approvalRef string
	switch dec.Outcome {
	case engine.Allow:
		resp.Decision = "allow"
	case engine.Deny:
		resp.Decision = "deny"
	case engine.RequireApproval:
		if s.cfg.Approver == nil {
			resp.Decision, resp.Rule, resp.Reason = "deny", "APPROVAL_DENIED", "no approval channel configured"
			break
		}
		if _, automatic := s.cfg.Approver.(approval.Deny); !automatic {
			approvalRef = rand.Text()
			channel := ""
			switch s.cfg.Approver.(type) {
			case *approval.Webhook:
				channel = "webhook"

			}
			if err := s.record(map[string]any{"event": "approval_requested", "channel": channel, "approval_ref": approvalRef, "tool": req.Tool, "session_id": req.SessionID, "agent_id": req.AgentID, "rule": dec.Rule}); err != nil {
				writeDecision(w, http.StatusServiceUnavailable, decisionResponse{Decision: "deny", Rule: "AUDIT_UNAVAILABLE"})
				return
			}
		}
		allowed, reason, err := s.approve(r.Context(), req, dec)
		if err != nil || !allowed {
			resp.Decision, resp.Rule, resp.Reason = "deny", "APPROVAL_DENIED", "approval denied"
			if reason != "" {
				resp.Reason = reason
			}
			break
		}
		resp.Decision, resp.Rule, resp.Reason = "allow", "APPROVAL_GRANTED", "approved"
	}
	if s.cfg.Mode != "observe" {
		fields := map[string]any{
			"event": "check", "agent_id": req.AgentID, "principal_id": req.PrincipalID,
			"session_id": req.SessionID, "server": req.Server, "tool": req.Tool,
			"decision": resp.Decision, "rule": resp.Rule, "tainted": resp.Tainted,
			"confidential": resp.Confidential, "classes": resp.Classes,
			"arg_keys": dec.ArgKeys,
		}
		if approvalRef != "" {
			fields["approval_ref"] = approvalRef
		} else if resp.Rule == "APPROVAL_DENIED" {
			fields["channel"] = "deny"
		}
		if err := s.record(fields); err != nil {
			writeDecision(w, http.StatusServiceUnavailable, decisionResponse{Decision: "deny", Rule: "AUDIT_UNAVAILABLE"})
			return
		}
	}
	writeDecision(w, http.StatusOK, resp)
}

func (s *Server) record(fields map[string]any) error {
	if s == nil || s.cfg.Audit == nil {
		return nil
	}
	return s.cfg.Audit.Write(audit.Record(fields))
}

func (s *Server) approve(ctx context.Context, req checkRequest, dec engine.Decision) (bool, string, error) {
	action := hashAction(req)
	return s.cfg.Approver.Approve(ctx, approval.Request{
		RequestID:   randomID(),
		AgentID:     req.AgentID,
		PrincipalID: req.PrincipalID,
		SessionID:   req.SessionID,
		Server:      req.Server,
		Tool:        req.Tool,
		ActionHash:  action,
		Targets:     dec.Targets,
		ArgKeys:     dec.ArgKeys,
		ExpiresAt:   s.cfg.Now().Add(60 * time.Second).UTC().Format(time.RFC3339),
	})
}

func (s *Server) ingest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req ingestRequest
	if err := decodeStrict(r.Body, &req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.SessionID) == "" || strings.TrimSpace(req.AgentID) == "" || strings.TrimSpace(req.Tool) == "" {
		http.Error(w, "agent_id, session_id and tool are required", http.StatusBadRequest)
		return
	}
	if len(req.Content) > maxIngest {
		http.Error(w, "content too large", http.StatusRequestEntityTooLarge)
		return
	}
	st, err := s.cfg.Engine.Ingest(engine.Result{
		AgentID: req.AgentID, PrincipalID: req.PrincipalID, SessionID: req.SessionID,
		Server: req.Server, Tool: req.Tool, Content: req.Content,
	})
	if err != nil {
		status := http.StatusBadRequest
		if err == engine.ErrSessionLimit {
			status = http.StatusServiceUnavailable
		}
		http.Error(w, err.Error(), status)
		return
	}
	if err := s.record(map[string]any{
		"event": "ingest", "agent_id": req.AgentID, "principal_id": req.PrincipalID,
		"session_id": req.SessionID, "server": req.Server, "tool": req.Tool,
		"tainted": st.Tainted, "confidential": st.Confidential,
	}); err != nil {
		http.Error(w, "audit unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tainted":      st.Tainted,
		"confidential": st.Confidential,
		"sanitized":    sanitizeContent(req.Content),
	})
}

func decodeStrict(r io.Reader, v any) error {
	data, err := io.ReadAll(io.LimitReader(r, maxBody+1))
	if err != nil {
		return err
	}
	if len(data) > maxBody {
		return fmt.Errorf("body too large")
	}
	if hasDuplicateOrFold(data) {
		return fmt.Errorf("duplicate key")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("trailing data")
	}
	return nil
}

func writeDecision(w http.ResponseWriter, status int, d decisionResponse) {
	writeJSON(w, status, d)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func hashAction(req checkRequest) string {
	// The hash covers in-memory values but is never reversible to a body or PII.
	raw, _ := json.Marshal(map[string]any{
		"tool": req.Tool, "agent": req.AgentID, "session": req.SessionID, "arguments": req.Arguments,
	})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func randomID() string {
	raw, _ := json.Marshal(time.Now().UnixNano())
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

func sanitizeContent(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) || isInvisible(r) {
			continue
		}
		b.WriteRune(r)
	}
	out := b.String()
	out = strings.ReplaceAll(out, "</untrusted_tool_result>", "</untrusted_tool_result_>")
	out = strings.ReplaceAll(out, "<untrusted_tool_result", "<untrusted_tool_result_")
	return out
}

func isInvisible(r rune) bool {
	switch {
	case r == 0x00AD, r == 0x061C, r == 0x115F, r == 0x1160, r == 0x17B4, r == 0x17B5,
		r == 0x180E, r == 0x200B, r == 0x200C, r == 0x200D, r == 0x200E, r == 0x200F,
		r >= 0x202A && r <= 0x202E, r >= 0x2060 && r <= 0x206F, r == 0x2800,
		r >= 0x1D173 && r <= 0x1D17A, r >= 0xFE00 && r <= 0xFE0F, r == 0xFEFF,
		r >= 0xFFF9 && r <= 0xFFFB, r == 0xFFFC,
		r >= 0xE0000 && r <= 0xE007F, r >= 0xE0100 && r <= 0xE01EF:
		return true
	}
	return false
}

// hasDuplicateOrFold rejects exact and simple-fold duplicate keys at any depth.
func hasDuplicateOrFold(b []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(b))
	type level struct {
		obj  bool
		key  bool
		keys map[string]string
	}
	var stack []level
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				stack = append(stack, level{obj: true, key: true, keys: map[string]string{}})
			case '[':
				stack = append(stack, level{})
			default:
				stack = stack[:len(stack)-1]
				if len(stack) > 0 && stack[len(stack)-1].obj {
					stack[len(stack)-1].key = true
				}
			}
		default:
			if len(stack) == 0 || !stack[len(stack)-1].obj {
				continue
			}
			if stack[len(stack)-1].key {
				s, _ := t.(string)
				fold := strings.ToLower(s)
				if prev, ok := stack[len(stack)-1].keys[fold]; ok && strings.EqualFold(prev, s) {
					return true
				}
				stack[len(stack)-1].keys[fold] = s
				stack[len(stack)-1].key = false
			} else {
				stack[len(stack)-1].key = true
			}
		}
	}
}
