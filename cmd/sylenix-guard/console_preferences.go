// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
)

// Preferences are a tiny allowlisted user-config document. They never contain
// tokens, audit data, policies or filesystem paths from the browser.
type consolePreferences struct {
	Theme   string `json:"theme"`
	Landing string `json:"landing"`
	Time    string `json:"time"`
}

const preferencesBodyLimit = 4096

var preferenceLandings = []string{
	"Overview",
	"Live monitor",
	"Session explorer",
	"Security insights",
	"Decisions",
	"Tool access",
	"Audit trail",
	"Policy editor",
	"Policy simulator",
	"Approvals",
	"Policy history",
	"Setup",
}

func defaultPreferences() consolePreferences {
	return consolePreferences{Theme: "system", Landing: "Overview", Time: "utc"}
}

func validatePreferences(p consolePreferences) (consolePreferences, error) {
	switch p.Theme {
	case "system", "light", "dark":
	default:
		return consolePreferences{}, errors.New("invalid theme")
	}
	validLanding := false
	for _, name := range preferenceLandings {
		if p.Landing == name {
			validLanding = true
			break
		}
	}
	if !validLanding {
		return consolePreferences{}, errors.New("invalid landing view")
	}
	switch p.Time {
	case "utc", "local":
	default:
		return consolePreferences{}, errors.New("invalid timestamp preference")
	}
	return p, nil
}

func decodePreferences(data []byte) (consolePreferences, error) {
	var p consolePreferences
	if len(data) == 0 || len(data) > preferencesBodyLimit || !json.Valid(data) || hasDuplicateKeys(data) || hasFoldCollidingKeys(data) {
		return consolePreferences{}, errors.New("invalid preferences")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return consolePreferences{}, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return consolePreferences{}, errors.New("trailing data")
	}
	return validatePreferences(p)
}

func (c *localConsole) preferencesPath() (string, error) {
	if c.prefPath != "" {
		return c.prefPath, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		return "", errors.New("no user configuration directory")
	}
	return filepath.Join(dir, "sylenix-guard", "console-preferences.json"), nil
}

func readPreferencesFile(path string) (consolePreferences, error) {
	defaults := defaultPreferences()
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return defaults, nil
	}
	if err != nil {
		return defaults, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > preferencesBodyLimit {
		return defaults, nil
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return defaults, nil
	}
	if err != nil {
		return defaults, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, preferencesBodyLimit+1))
	if err != nil {
		return defaults, err
	}
	if len(data) > preferencesBodyLimit {
		return defaults, nil
	}
	p, err := decodePreferences(data)
	if err != nil {
		return defaults, nil
	}
	return p, nil
}

func writePreferencesFile(path string, p consolePreferences) error {
	normalized, err := validatePreferences(p)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("invalid preferences directory")
	}
	_ = os.Chmod(dir, 0o700)
	if target, err := os.Lstat(path); err == nil {
		if !target.Mode().IsRegular() || target.Mode()&os.ModeSymlink != 0 {
			return errors.New("invalid preferences file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	raw, err := json.Marshal(normalized)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp, err := os.CreateTemp(dir, ".console-preferences-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func readBoundedBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	return io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
}

func discardBoundedBody(w http.ResponseWriter, r *http.Request, limit int64) bool {
	if _, err := readBoundedBody(w, r, limit); err != nil {
		http.Error(w, "Request body is too large.", http.StatusRequestEntityTooLarge)
		return false
	}
	return true
}

func (c *localConsole) preferences(w http.ResponseWriter, r *http.Request) {
	path, err := c.preferencesPath()
	if err != nil {
		http.Error(w, "Preferences unavailable.", http.StatusInternalServerError)
		return
	}
	switch r.URL.Path {
	case "/preferences":
		if !discardBoundedBody(w, r, preferencesBodyLimit) {
			return
		}
		p, err := readPreferencesFile(path)
		if err != nil {
			http.Error(w, "Preferences unavailable.", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(p)
	case "/preferences/save":
		data, err := readBoundedBody(w, r, preferencesBodyLimit)
		if err != nil {
			http.Error(w, "Preferences exceed 4 KiB.", http.StatusRequestEntityTooLarge)
			return
		}
		p, err := decodePreferences(data)
		if err != nil {
			http.Error(w, "Invalid preferences. Use system, light or dark; a listed landing view; and utc or local timestamps.", http.StatusBadRequest)
			return
		}
		if err := writePreferencesFile(path, p); err != nil {
			http.Error(w, "Cannot save preferences. Check the local configuration directory.", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(p)
	case "/preferences/reset":
		if !discardBoundedBody(w, r, preferencesBodyLimit) {
			return
		}
		p := defaultPreferences()
		if err := writePreferencesFile(path, p); err != nil {
			http.Error(w, "Cannot reset preferences. Check the local configuration directory.", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(p)
	default:
		http.NotFound(w, r)
	}
}
