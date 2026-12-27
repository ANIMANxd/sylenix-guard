// SPDX-License-Identifier: Apache-2.0

// Package audit implements the local tamper-evident JSONL audit log.
package audit

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// ErrLegacyUnchained means the file predates seq/prev_hash chaining.
var ErrLegacyUnchained = fmt.Errorf("audit file is not hash-chained")

// Record is one audit record. Callers must never place argument values, PII,
// tool output or secrets in it.
type Record map[string]any

// Writer appends hash-chained records with optional Ed25519 signatures.
type Writer struct {
	mu      sync.Mutex
	f       *os.File
	path    string
	seq     uint64
	prev    string
	signKey ed25519.PrivateKey
	now     func() time.Time
}

// Open opens or creates path and resumes the chain from the last line. A
// corrupt or unchained tail fails closed.
func Open(path string, signKey ed25519.PrivateKey) (*Writer, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	w := &Writer{f: f, path: path, signKey: signKey, now: time.Now}
	if err := w.resume(); err != nil {
		_ = f.Close()
		return nil, err
	}
	return w, nil
}

func (w *Writer) resume() error {
	info, err := w.f.Stat()
	if err != nil {
		return err
	}
	if info.Size() == 0 {
		w.prev = genesisHash()
		w.seq = 1
		return nil
	}
	data, err := readTail(w.path, 256<<10)
	if err != nil {
		return err
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return fmt.Errorf("incomplete audit tail: missing newline")
	}
	lines := bytes.Split(bytes.TrimRight(data, "\r\n"), []byte("\n"))
	var last Record
	for i := len(lines) - 1; i >= 0; i-- {
		line := bytes.TrimSpace(lines[i])
		if len(line) == 0 {
			continue
		}
		if json.Unmarshal(line, &last) != nil {
			return fmt.Errorf("corrupt audit tail")
		}
		break
	}
	if last == nil {
		return fmt.Errorf("corrupt audit tail")
	}
	seq, ok := last["seq"].(float64)
	if !ok {
		return ErrLegacyUnchained
	}
	if seq < 1 || seq >= 1<<53 || float64(uint64(seq)) != seq {
		return fmt.Errorf("invalid audit tail sequence")
	}
	prev, _ := last["prev_hash"].(string)
	if !validHash(prev) || (seq == 1 && prev != genesisHash()) {
		return fmt.Errorf("invalid audit tail previous hash")
	}
	hash, ok := last["hash"].(string)
	if !ok || !validHash(hash) {
		return fmt.Errorf("corrupt audit tail hash")
	}
	var pub ed25519.PublicKey
	if w.signKey != nil {
		pub = w.signKey.Public().(ed25519.PublicKey)
	}
	if err := verifyRecord(last, pub); err != nil {
		return fmt.Errorf("audit tail: %w", err)
	}
	w.seq = uint64(seq) + 1
	w.prev = hash
	return nil
}

func readTail(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	start := info.Size() - max
	if start < 0 {
		start = 0
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(f, max))
}

// Write appends one record. The caller supplies event fields; seq, ts,
// prev_hash, hash and sig are managed here.
func (w *Writer) Write(fields Record) error {
	if fields == nil {
		fields = Record{}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return fmt.Errorf("audit writer is closed")
	}
	rec := Record{}
	for k, v := range fields {
		rec[k] = v
	}
	if _, ok := rec["ts"]; !ok {
		rec["ts"] = w.now().UTC().Format(time.RFC3339Nano)
	}
	rec["seq"] = w.seq
	rec["prev_hash"] = w.prev
	delete(rec, "hash")
	delete(rec, "sig")
	canonical, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(canonical)
	h := hex.EncodeToString(sum[:])
	rec["hash"] = h
	if w.signKey != nil {
		sig := ed25519.Sign(w.signKey, sum[:])
		rec["sig"] = base64.StdEncoding.EncodeToString(sig)
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if _, err := w.f.Write(append(line, '\n')); err != nil {
		return err
	}
	w.seq++
	w.prev = h
	return nil
}

// Sync flushes the writer to durable storage.
func (w *Writer) Sync() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return nil
	}
	return w.f.Sync()
}

// Close closes the writer.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		return nil
	}
	err := w.f.Close()
	w.f = nil
	return err
}

// Verify checks the entire chain and optional signatures.
func Verify(path string, pub ed25519.PublicKey) error {
	return verifyStream(path, pub, nil)
}

// Replay validates the opened chain before startup completes. Callers must
// discard all reconstructed state on error, even after successful callbacks.
func (w *Writer) Replay(visit func(Record) error) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.seq == 1 {
		return nil
	}
	var pub ed25519.PublicKey
	if w.signKey != nil {
		pub = w.signKey.Public().(ed25519.PublicKey)
	}
	next, prev := uint64(1), genesisHash()
	err := verifyStream(w.path, pub, func(rec Record) error {
		next++
		prev = rec["hash"].(string)
		return visit(rec)
	})
	if err != nil {
		return err
	}
	if next != w.seq || prev != w.prev {
		return fmt.Errorf("audit changed during recovery")
	}
	return nil
}

func verifyStream(path string, pub ed25519.PublicKey, visit func(Record) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return VisitVerified(f, pub, visit)
}

// VisitVerified streams the chain. Discard all results if verification fails.
func VisitVerified(r io.Reader, pub ed25519.PublicKey, visit func(Record) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 10<<20)
	sc.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if atEOF && len(data) > 0 && !bytes.Contains(data, []byte{'\n'}) {
			return 0, nil, fmt.Errorf("incomplete audit tail: missing newline")
		}
		return bufio.ScanLines(data, atEOF)
	})
	wantSeq := uint64(1)
	prev := genesisHash()
	lineNo := 0
	seen := 0
	for sc.Scan() {
		lineNo++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		seen++
		var rec Record
		if err := json.Unmarshal(line, &rec); err != nil {
			return fmt.Errorf("line %d: invalid JSON", lineNo)
		}
		seq, ok := rec["seq"].(float64)
		if !ok {
			if lineNo == 1 {
				return ErrLegacyUnchained
			}
			return fmt.Errorf("line %d: invalid seq", lineNo)
		}
		if seq != float64(wantSeq) {
			return fmt.Errorf("line %d: invalid seq", lineNo)
		}
		gotPrev, _ := rec["prev_hash"].(string)
		if gotPrev != prev {
			return fmt.Errorf("line %d: prev_hash mismatch", lineNo)
		}
		if err := verifyRecord(rec, pub); err != nil {
			return fmt.Errorf("line %d: %w", lineNo, err)
		}
		prev = rec["hash"].(string)
		if visit != nil {
			if err := visit(rec); err != nil {
				return fmt.Errorf("line %d: %w", lineNo, err)
			}
		}
		wantSeq++
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if seen == 0 {
		return fmt.Errorf("audit file is empty")
	}
	return nil
}

func verifyRecord(rec Record, pub ed25519.PublicKey) error {
	gotHash, _ := rec["hash"].(string)
	canonical := Record{}
	for k, v := range rec {
		if k == "hash" || k == "sig" {
			continue
		}
		canonical[k] = v
	}
	raw, err := json.Marshal(canonical)
	if err != nil {
		return fmt.Errorf("cannot canonicalize")
	}
	sum := sha256.Sum256(raw)
	if gotHash != hex.EncodeToString(sum[:]) {
		return fmt.Errorf("hash mismatch")
	}
	if pub != nil {
		sigText, _ := rec["sig"].(string)
		sig, err := base64.StdEncoding.DecodeString(sigText)
		if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, sum[:], sig) {
			return fmt.Errorf("signature invalid")
		}
	}
	return nil
}

// Read returns all parsed records. It is intended for verification and tests,
// never for the hot path.
func Read(path string) ([]Record, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 10<<20)
	var out []Record
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec Record
		if err := json.Unmarshal(line, &rec); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, sc.Err()
}

func genesisHash() string { return string(bytes.Repeat([]byte{'0'}, sha256.Size*2)) }

func validHash(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
