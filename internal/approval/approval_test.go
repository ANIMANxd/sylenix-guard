// SPDX-License-Identifier: Apache-2.0

package approval

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ANIMANxd/sylenix-guard/internal/engine"
)

func TestWebhookSignedResponseAndHostOnly(t *testing.T) {
	secret := []byte("test-secret")
	var got Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.Header().Set("X-Sylenix-Signature", "sha256="+ResponseSignature(secret, got.RequestID, "allow"))
		_, _ = w.Write([]byte(`{"decision":"allow","reason":"ok"}`))
	}))
	defer srv.Close()
	wh, err := NewWebhook(WebhookConfig{URL: srv.URL, Secret: secret})
	if err != nil {
		t.Fatal(err)
	}
	req := Request{
		RequestID: "req-1", AgentID: "a", SessionID: "t", Server: "s", Tool: "send",
		Targets: []engine.Target{{Kind: "destination", Category: "destination", Value: "allowed.example"}},
	}
	ok, _, err := wh.Approve(t.Context(), req)
	if err != nil || !ok {
		t.Fatalf("approve = %v %v", ok, err)
	}
	if len(got.Targets) != 1 || got.Targets[0].Value != "allowed.example" {
		t.Fatalf("target = %+v", got.Targets)
	}
}

func TestWebhookRedirectAndBadSignatureFailClosed(t *testing.T) {
	secret := []byte("test-secret")
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/elsewhere", http.StatusFound)
	}))
	defer redirect.Close()
	wh, err := NewWebhook(WebhookConfig{URL: redirect.URL, Secret: secret})
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, err := wh.Approve(t.Context(), Request{RequestID: "r"}); err == nil || ok {
		t.Fatal("redirect was not rejected")
	}

	unsigned := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"decision":"allow"}`))
	}))
	defer unsigned.Close()
	wh, err = NewWebhook(WebhookConfig{URL: unsigned.URL, Secret: secret})
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, err := wh.Approve(t.Context(), Request{RequestID: "r"}); err == nil || ok {
		t.Fatal("unsigned response was accepted")
	}
}

func TestWebhookRequiresInternalURL(t *testing.T) {
	if _, err := NewWebhook(WebhookConfig{URL: "https://example.com", Secret: []byte("x")}); err != nil {
		t.Fatalf("https should be accepted: %v", err)
	}
	if _, err := NewWebhook(WebhookConfig{URL: "http://example.com", Secret: []byte("x")}); err == nil {
		t.Fatal("plain http non-loopback was accepted")
	}
	if ResponseSignature([]byte("s"), "r", "allow") == "" {
		t.Fatal("signature is empty")
	}
}
