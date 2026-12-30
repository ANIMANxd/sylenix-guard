// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"sort"
	"sync"
	"time"
)

// A console may accept one names-only registry from a local, non-browser client.
// Its write-only credential cannot read audit data or authorize any tool.
type registryImport struct {
	mu      sync.Mutex
	key     string
	expires time.Time
	names   []string
}

func (p *registryImport) manage(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if r.URL.Path == "/registry/start" {
		var secret [32]byte
		if _, err := rand.Read(secret[:]); err != nil {
			http.Error(w, "Cannot create import", 500)
			return
		}
		p.key = hex.EncodeToString(secret[:])
		p.names = nil
		p.expires = time.Now().Add(5 * time.Minute)
		json.NewEncoder(w).Encode(map[string]string{"key": p.key})
		return
	}
	if p.key == "" || !time.Now().Before(p.expires) || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Import-Key")), []byte(p.key)) != 1 {
		http.Error(w, "Import expired or replaced.", 410)
		return
	}
	if r.URL.Path == "/registry/cancel" {
		p.names = nil
		p.key = ""
	}
	json.NewEncoder(w).Encode(map[string]any{"names": p.names})
	if p.names != nil {
		p.names = nil
		p.key = ""
	}
}

var registryName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

func (p *registryImport) receive(w http.ResponseWriter, r *http.Request) {
	valid := func() bool {
		return p.key != "" && p.names == nil && time.Now().Before(p.expires) && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+p.key)) == 1
	}
	p.mu.Lock()
	ok := valid()
	p.mu.Unlock()
	if !ok || r.Method != "POST" || r.Header.Get("Origin") != "" || r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "Import denied", 403)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
	var names []string
	if err != nil || json.Unmarshal(data, &names) != nil || len(names) == 0 || len(names) > 4096 {
		http.Error(w, "Expected a JSON array of 1–4096 tool names.", 400)
		return
	}
	sort.Strings(names)
	for i, name := range names {
		if !registryName.MatchString(name) || i > 0 && name == names[i-1] {
			http.Error(w, "Invalid or duplicate tool name.", 400)
			return
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !valid() {
		http.Error(w, "Import denied", 403)
		return
	}
	p.names = names
	w.WriteHeader(http.StatusNoContent)
}
