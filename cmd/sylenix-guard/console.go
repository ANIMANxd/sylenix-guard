// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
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
	"runtime"
	"sync"
	"time"

	"github.com/ANIMANxd/sylenix-guard/internal/audit"
	"github.com/ANIMANxd/sylenix-guard/internal/policy"
)

//go:embed console/*
var consoleFiles embed.FS

type localConsole struct {
	host, token, path string
	key               ed25519.PublicKey
	mu                sync.Mutex
	last              os.FileInfo
	cache             []byte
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
		mime := map[string]string{
			"/": "text/html; charset=utf-8", "/app.js": "text/javascript; charset=utf-8",
			"/style.css": "text/css; charset=utf-8", "/Geist.woff2": "font/woff2",
			"/GeistMono.woff2": "font/woff2", "/OFL.txt": "text/plain; charset=utf-8",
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
	if r.Method != "POST" || r.Header.Get("Origin") != "http://"+c.host || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+c.token)) != 1 {
		http.Error(w, "Reopen the private link printed by Guard.", 403)
		return
	}
	h.Set("Content-Type", "application/json")
	var result []byte
	var err error
	switch r.URL.Path {
	case "/example":
		body, e := consoleFiles.ReadFile("console/example.jsonl")
		if e != nil {
			http.Error(w, "Example unavailable", 500)
			return
		}
		// This bundled synthetic trace is independent of the operator's key.
		result, err = (&localConsole{}).inspect(bytes.NewReader(body))
	case "/status":
		result, _ = json.Marshal(map[string]any{"follow": c.path != "", "signed": c.key != nil, "version": version})
	case "/follow":
		result, err = c.follow(r.Header.Get("X-Reverify") == "1")
	case "/verify":
		result, err = c.inspect(http.MaxBytesReader(w, r.Body, 32<<20))
	case "/policy":
		data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
		if e != nil {
			http.Error(w, "Policy exceeds 256 KiB.", 413)
			return
		}
		if _, e = parsePolicyBytes(data); e != nil {
			http.Error(w, "Invalid Guard policy. Check field names, classes and paths.", 400)
			return
		}
		if _, e = policy.Parse(data); e != nil {
			http.Error(w, "Use a Sidecar-compatible policy without MCP command allowlists.", 400)
			return
		}
		raw, e := parsePolicyRaw(data)
		if e != nil {
			http.Error(w, "Cannot read policy.", 400)
			return
		}
		result, err = json.Marshal(raw)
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

// Cache unchanged files between polls. Explicit verification always rescans.
func (c *localConsole) follow(force bool) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	info, err := os.Lstat(c.path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("unavailable")
	}
	if !force && c.last != nil && os.SameFile(c.last, info) && c.last.Size() == info.Size() && c.last.ModTime().Equal(info.ModTime()) {
		return c.cache, nil
	}
	f, err := os.Open(c.path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := c.inspect(io.LimitReader(f, info.Size()))
	if err == nil {
		c.last, c.cache = info, data
	} else {
		c.last, c.cache = nil, nil
	}
	return data, err
}

type consoleEvent struct {
	Capability                        string
	Seq                               int
	Time, Event, Tool, Decision, Rule string
	Tainted, Confidential             bool
}

func (c *localConsole) inspect(r io.Reader) ([]byte, error) {
	const limit = 500
	var ring [limit]consoleEvent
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
		ring[count%limit] = e
		count++
		return nil
	})
	if err != nil {
		return nil, err
	}
	events := make([]consoleEvent, 0, min(count, limit))
	for i := count - 1; i >= max(0, count-limit); i-- {
		events = append(events, ring[i%limit])
	}
	return json.Marshal(map[string]any{"events": events, "count": count})
}
