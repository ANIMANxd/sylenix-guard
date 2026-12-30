// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/ANIMANxd/sylenix-guard/internal/policy"
)

const draftLimit = 256 << 10

var revisionID = regexp.MustCompile(`^[0-9a-f]{64}$`)

type revision struct {
	ID    string
	Saved time.Time
	Size  int64
}

func normalizeDraft(input []byte) ([]byte, error) {
	if _, err := parsePolicyBytes(input); err != nil {
		return nil, errors.New("Invalid Guard policy. Check field names, classes and paths.")
	}
	if _, err := policy.Parse(input); err != nil {
		return nil, errors.New("Use a Sidecar-compatible policy without MCP command allowlists.")
	}
	raw, err := parsePolicyRaw(input)
	if err != nil {
		return nil, errors.New("Cannot read policy.")
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return nil, errors.New("Cannot encode policy.")
	}
	// Validate the actual bytes that will be stored and handed off.
	if _, err = parsePolicyBytes(data); err != nil {
		return nil, errors.New("Invalid normalized policy.")
	}
	if _, err = policy.Parse(data); err != nil {
		return nil, errors.New("Invalid normalized Sidecar policy.")
	}
	return data, nil
}

func (c *localConsole) revisionRoot(create bool) (*os.Root, error) {
	if c.draftDir == "" {
		return nil, errors.New("no draft directory")
	}
	if create {
		if err := os.MkdirAll(c.draftDir, 0700); err != nil {
			return nil, err
		}
	}
	info, err := os.Lstat(c.draftDir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("invalid draft directory")
	}
	return os.OpenRoot(c.draftDir)
}

func readRevision(root *os.Root, id string) ([]byte, error) {
	if !revisionID.MatchString(id) {
		return nil, errors.New("invalid revision")
	}
	name := id + ".json"
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > draftLimit {
		return nil, errors.New("unavailable revision")
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, draftLimit+1))
	if err != nil || len(data) > draftLimit || fmt.Sprintf("%x", sha256.Sum256(data)) != id {
		return nil, errors.New("revision changed")
	}
	canonical, err := normalizeDraft(data)
	if err != nil || !bytes.Equal(canonical, data) {
		return nil, errors.New("revision is not valid")
	}
	return data, nil
}

// Names are derived solely from normalized policy bytes. No endpoint accepts a
// deployment path, mutable revision or signing key.
func saveRevision(root *os.Root, data []byte) (string, error) {
	id := fmt.Sprintf("%x", sha256.Sum256(data))
	name := id + ".json"
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if errors.Is(err, os.ErrExist) {
		_, err = readRevision(root, id)
		return id, err
	}
	if err != nil {
		return "", err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = root.Remove(name)
		return "", err
	}
	return id, nil
}

func listRevisions(root *os.Root) ([]revision, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	list := []revision{}
	for _, entry := range entries {
		name := entry.Name()
		if len(name) != 69 || filepath.Ext(name) != ".json" || !revisionID.MatchString(name[:64]) {
			continue
		}
		info, e := root.Lstat(name)
		if e != nil || !info.Mode().IsRegular() {
			continue
		}
		list = append(list, revision{name[:64], info.ModTime().UTC(), info.Size()})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Saved.Equal(list[j].Saved) {
			return list[i].ID < list[j].ID
		}
		return list[i].Saved.After(list[j].Saved)
	})
	return list, nil
}

func (c *localConsole) revisions(w http.ResponseWriter, r *http.Request) {
	save := r.URL.Path == "/versions/save"
	var data []byte
	if save {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, draftLimit))
		if err != nil {
			http.Error(w, "Policy exceeds 256 KiB.", 413)
			return
		}
		data, err = normalizeDraft(body)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if len(data) > draftLimit {
			http.Error(w, "Normalized policy exceeds 256 KiB.", 413)
			return
		}
	}
	root, err := c.revisionRoot(save)
	if r.URL.Path == "/versions" && errors.Is(err, os.ErrNotExist) {
		w.Write([]byte("[]"))
		return
	}
	if err != nil {
		http.Error(w, "Local draft history is unavailable.", 500)
		return
	}
	defer root.Close()
	switch r.URL.Path {
	case "/versions":
		list, err := listRevisions(root)
		if err != nil {
			http.Error(w, "Cannot read version list.", 500)
			return
		}
		json.NewEncoder(w).Encode(list)
	case "/versions/save":
		id, err := saveRevision(root, data)
		if err != nil {
			http.Error(w, "Cannot save revision. Check local history and permissions.", 409)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"id": id})
	case "/versions/read":
		id, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64))
		if err != nil || !revisionID.Match(id) {
			http.Error(w, "Invalid revision.", 400)
			return
		}
		body, err := readRevision(root, string(id))
		if err != nil {
			http.Error(w, "Revision missing, modified or invalid. Export refused.", 409)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"raw": string(body)})
	}
}
