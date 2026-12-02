// SPDX-License-Identifier: Apache-2.0

// Package approval implements the headless approval channels.
package approval

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ANIMANxd/sylenix-guard/internal/engine"
)

// Request is the sanitized approval request. It never contains argument values,
// bodies, SQL, query strings or credentials.
type Request struct {
	RequestID   string          `json:"request_id"`
	AgentID     string          `json:"agent_id"`
	PrincipalID string          `json:"principal_id"`
	SessionID   string          `json:"session_id"`
	Server      string          `json:"server"`
	Tool        string          `json:"tool"`
	ActionHash  string          `json:"action_hash"`
	Targets     []engine.Target `json:"targets"`
	ArgKeys     []string        `json:"arg_keys"`
	ExpiresAt   string          `json:"expires_at"`
}

// Response is the approver's answer.
type Response struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
}

// Approver waits for an allow/deny answer.
type Approver interface {
	Approve(ctx context.Context, req Request) (bool, string, error)
}

// Deny is the fail-closed default.
type Deny struct{}

func (Deny) Approve(context.Context, Request) (bool, string, error) {
	return false, "approval disabled", nil
}

// DialogFunc adapts the existing OS dialog to the Approver interface.
type DialogFunc func(context.Context, Request) (bool, string, error)

func (f DialogFunc) Approve(ctx context.Context, req Request) (bool, string, error) {
	return f(ctx, req)
}

// WebhookConfig configures the internal HMAC approval endpoint.
type WebhookConfig struct {
	URL        string
	Secret     []byte
	Timeout    time.Duration
	HTTPClient *http.Client
}

// Webhook posts a signed request and verifies a signed response. Redirects are
// never followed.
type Webhook struct {
	cfg    WebhookConfig
	client *http.Client
}

// NewWebhook validates the URL and builds the fail-closed client.
func NewWebhook(cfg WebhookConfig) (*Webhook, error) {
	u, err := url.Parse(strings.TrimSpace(cfg.URL))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("webhook URL is invalid")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname())) {
		return nil, fmt.Errorf("webhook URL must be https or loopback http")
	}
	if len(cfg.Secret) == 0 {
		return nil, fmt.Errorf("webhook secret is required")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: cfg.Timeout}
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return fmt.Errorf("webhook redirects are not allowed")
	}
	return &Webhook{cfg: cfg, client: client}, nil
}

func isLoopback(host string) bool {
	return host == "127.0.0.1" || host == "::1" || strings.EqualFold(host, "localhost")
}

// Approve sends one signed request and verifies the signed response.
func (w *Webhook) Approve(ctx context.Context, req Request) (bool, string, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return false, "", err
	}
	ts := fmt.Sprintf("%d", time.Now().Unix())
	nonce, err := randomHex(16)
	if err != nil {
		return false, "", err
	}
	sig := requestSignature(w.cfg.Secret, ts, nonce, body)
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, w.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return false, "", err
	}
	hreq.Header.Set("Content-Type", "application/json")
	hreq.Header.Set("X-Sylenix-Timestamp", ts)
	hreq.Header.Set("X-Sylenix-Nonce", nonce)
	hreq.Header.Set("X-Sylenix-Signature", "sha256="+sig)
	resp, err := w.client.Do(hreq)
	if err != nil {
		return false, "", fmt.Errorf("webhook request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return false, "", fmt.Errorf("webhook returned non-2xx")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10+1))
	if err != nil || len(data) > 16<<10 {
		return false, "", fmt.Errorf("webhook response unreadable")
	}
	var answer Response
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&answer); err != nil {
		return false, "", fmt.Errorf("webhook response malformed")
	}
	answer.Decision = strings.ToLower(strings.TrimSpace(answer.Decision))
	if answer.Decision != "allow" && answer.Decision != "deny" {
		return false, "", fmt.Errorf("webhook response decision invalid")
	}
	if !verifyResponse(w.cfg.Secret, req.RequestID, answer.Decision, resp.Header.Get("X-Sylenix-Signature")) {
		return false, "", fmt.Errorf("webhook response signature invalid")
	}
	if answer.Decision == "allow" {
		return true, answer.Reason, nil
	}
	return false, answer.Reason, nil
}

func requestSignature(secret []byte, ts, nonce string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(ts + "\n" + nonce + "\n"))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// ResponseSignature is exported for the test endpoint and callers that must
// sign a response.
func ResponseSignature(secret []byte, requestID, decision string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(requestID + "\n" + strings.ToLower(decision)))
	return hex.EncodeToString(mac.Sum(nil))
}

func verifyResponse(secret []byte, requestID, decision, header string) bool {
	const prefix = "sha256="
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	want := ResponseSignature(secret, requestID, decision)
	return hmac.Equal([]byte(strings.ToLower(strings.TrimPrefix(header, prefix))), []byte(want))
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
