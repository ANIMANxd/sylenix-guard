// SPDX-License-Identifier: Apache-2.0

// Package policy implements the strict v0.2 policy schema, capability classes
// and Ed25519 signing helpers. It is stdlib-only.
package policy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ANIMANxd/sylenix-guard/internal/engine"
)

// Tool is one strict policy tool entry.
type Tool struct {
	Class           string   `json:"class"`
	PathKeys        []string `json:"path_keys,omitempty"`
	AllowPaths      []string `json:"allow_paths,omitempty"`
	Trust           bool     `json:"trust,omitempty"`
	LocalStoredKeys []string `json:"local_stored_keys,omitempty"`
}

// Server is one server entry.
type Server struct {
	TrustMetadata bool            `json:"trust_metadata,omitempty"`
	Tools         map[string]Tool `json:"tools,omitempty"`
}

// Egress is the host allow/deny policy.
type Egress struct {
	AllowHosts []string `json:"allow_hosts,omitempty"`
	DenyHosts  []string `json:"deny_hosts,omitempty"`
}

// Policy is the strict v0.2 policy document.
type Policy struct {
	Version           int               `json:"version"`
	Profile           string            `json:"profile,omitempty"`
	Approval          string            `json:"approval,omitempty"`
	Spotlight         *bool             `json:"spotlight,omitempty"`
	SensitivePaths    []string          `json:"sensitive_paths,omitempty"`
	Egress            *Egress           `json:"egress,omitempty"`
	AllowlistEnforced *bool             `json:"allowlist_enforced,omitempty"`
	Servers           map[string]Server `json:"servers,omitempty"`
}

// Classes are the five non-coding capability classes plus the Phase 1 aliases.
var Classes = map[string]bool{
	"read_untrusted": true, "read_sensitive": true, "write_scoped": true,
	"write_high_impact": true, "egress_external": true,
	"read": true, "write": true, "exec": true, "egress": true,
}

// LoadFile reads and validates a policy file.
func LoadFile(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// LoadTemplate loads one archetype from root by filename.
func LoadTemplate(root, name string) (*Policy, error) {
	return LoadFile(filepath.Join(root, name))
}

// Parse parses strict YAML or JSON. Unknown fields and duplicate keys fail.
func Parse(data []byte) (*Policy, error) {
	if HasDuplicateKeys(data) {
		return nil, fmt.Errorf("policy has duplicate JSON/YAML keys")
	}
	var raw any
	var err error
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
	} else {
		raw, err = parseYAMLText(string(data))
		if err != nil {
			return nil, err
		}
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("policy must be a mapping")
	}
	pf, err := decodePolicy(m)
	if err != nil {
		return nil, err
	}
	if err := Validate(pf); err != nil {
		return nil, err
	}
	return pf, nil
}

func decodePolicy(m map[string]any) (*Policy, error) {
	allowed := map[string]bool{
		"version": true, "profile": true, "approval": true, "spotlight": true,
		"sensitive_paths": true, "egress": true, "allowlist_enforced": true,
		"servers": true,
	}
	for k := range m {
		if !allowed[k] {
			return nil, fmt.Errorf("unknown policy field %q", k)
		}
	}
	pf := &Policy{Approval: "deny"}
	var err error
	if pf.Version, err = asInt(m["version"]); err != nil {
		return nil, fmt.Errorf("version: %w", err)
	}
	if v, ok := m["profile"]; ok {
		pf.Profile, _ = v.(string)
	}
	if v, ok := m["approval"]; ok {
		pf.Approval, _ = v.(string)
	}
	if v, ok := m["spotlight"]; ok {
		b, ok := v.(bool)
		if !ok {
			return nil, fmt.Errorf("spotlight must be a boolean")
		}
		pf.Spotlight = &b
	}
	if v, ok := m["sensitive_paths"]; ok {
		pf.SensitivePaths, err = asStringList(v)
		if err != nil {
			return nil, fmt.Errorf("sensitive_paths: %w", err)
		}
	}
	if v, ok := m["egress"]; ok {
		em, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("egress must be a mapping")
		}
		for k := range em {
			if k != "allow_hosts" && k != "deny_hosts" {
				return nil, fmt.Errorf("unknown egress field %q", k)
			}
		}
		eg := &Egress{}
		if x, ok := em["allow_hosts"]; ok {
			eg.AllowHosts, err = asStringList(x)
			if err != nil {
				return nil, fmt.Errorf("egress.allow_hosts: %w", err)
			}
		}
		if x, ok := em["deny_hosts"]; ok {
			eg.DenyHosts, err = asStringList(x)
			if err != nil {
				return nil, fmt.Errorf("egress.deny_hosts: %w", err)
			}
		}
		pf.Egress = eg
	}
	if v, ok := m["allowlist_enforced"]; ok {
		b, ok := v.(bool)
		if !ok {
			return nil, fmt.Errorf("allowlist_enforced must be a boolean")
		}
		pf.AllowlistEnforced = &b
	}
	if v, ok := m["servers"]; ok {
		sm, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("servers must be a mapping")
		}
		pf.Servers = map[string]Server{}
		for name, sv := range sm {
			smap, ok := sv.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("servers.%s must be a mapping", name)
			}
			srv := Server{}
			for k := range smap {
				if k != "trust_metadata" && k != "tools" {
					return nil, fmt.Errorf("unknown servers.%s field %q", name, k)
				}
			}
			if x, ok := smap["trust_metadata"]; ok {
				b, ok := x.(bool)
				if !ok {
					return nil, fmt.Errorf("servers.%s.trust_metadata must be a boolean", name)
				}
				srv.TrustMetadata = b
			}
			if x, ok := smap["tools"]; ok {
				tm, ok := x.(map[string]any)
				if !ok {
					return nil, fmt.Errorf("servers.%s.tools must be a mapping", name)
				}
				srv.Tools = map[string]Tool{}
				for tname, tv := range tm {
					tmap, ok := tv.(map[string]any)
					if !ok {
						return nil, fmt.Errorf("servers.%s.tools.%s must be a mapping", name, tname)
					}
					for k := range tmap {
						switch k {
						case "class", "path_keys", "allow_paths", "trust", "local_stored_keys":
						default:
							return nil, fmt.Errorf("unknown servers.%s.tools.%s field %q", name, tname, k)
						}
					}
					tool := Tool{}
					tool.Class, _ = tmap["class"].(string)
					if x, ok := tmap["path_keys"]; ok {
						tool.PathKeys, err = asStringList(x)
						if err != nil {
							return nil, fmt.Errorf("servers.%s.tools.%s.path_keys: %w", name, tname, err)
						}
					}
					if x, ok := tmap["allow_paths"]; ok {
						tool.AllowPaths, err = asStringList(x)
						if err != nil {
							return nil, fmt.Errorf("servers.%s.tools.%s.allow_paths: %w", name, tname, err)
						}
					}
					if x, ok := tmap["trust"]; ok {
						b, ok := x.(bool)
						if !ok {
							return nil, fmt.Errorf("servers.%s.tools.%s.trust must be a boolean", name, tname)
						}
						tool.Trust = b
					}
					if x, ok := tmap["local_stored_keys"]; ok {
						tool.LocalStoredKeys, err = asStringList(x)
						if err != nil {
							return nil, fmt.Errorf("servers.%s.tools.%s.local_stored_keys: %w", name, tname, err)
						}
					}
					srv.Tools[tname] = tool
				}
			}
			pf.Servers[name] = srv
		}
	}
	return pf, nil
}

// Validate enforces the v0.2 policy contract.
func Validate(pf *Policy) error {
	if pf == nil {
		return fmt.Errorf("policy is nil")
	}
	if pf.Version != 1 {
		return fmt.Errorf("version must be 1")
	}
	if pf.Approval == "" {
		pf.Approval = "deny"
	}
	switch pf.Approval {
	case "deny", "dialog", "webhook":
	default:
		return fmt.Errorf("approval must be deny, dialog or webhook")
	}
	for sname, srv := range pf.Servers {
		for tname, tool := range srv.Tools {
			if !Classes[tool.Class] {
				return fmt.Errorf("servers.%s.tools.%s: unknown class %q", sname, tname, tool.Class)
			}
			if tool.Class == "exec" || tool.Class == "write_high_impact" {
				if len(tool.AllowPaths) > 0 {
					return fmt.Errorf("servers.%s.tools.%s: allow_paths needs a scoped write class", sname, tname)
				}
			}
			if tool.LocalStoredKeys != nil {
				if tool.Class != "write_scoped" {
					return fmt.Errorf("servers.%s.tools.%s: local_stored_keys needs class write_scoped", sname, tname)
				}
				if len(tool.AllowPaths) == 0 {
					return fmt.Errorf("servers.%s.tools.%s: local_stored_keys needs allow_paths", sname, tname)
				}
				if err := engine.ValidateLocalStoredKeys(tool.LocalStoredKeys); err != nil {
					return fmt.Errorf("servers.%s.tools.%s: local_stored_keys: %w", sname, tname, err)
				}
				keyNorm := strings.NewReplacer("_", "", "-", "")
				for _, pk := range tool.PathKeys {
					pk = strings.ToLower(strings.TrimSpace(pk))
					for _, k := range tool.LocalStoredKeys {
						if pk == k || keyNorm.Replace(pk) == keyNorm.Replace(k) {
							return fmt.Errorf("servers.%s.tools.%s: local_stored_keys conflicts with path_keys", sname, tname)
						}
					}
				}
			}
		}
	}
	return nil
}

func asInt(v any) (int, error) {
	switch t := v.(type) {
	case json.Number:
		n, err := t.Int64()
		return int(n), err
	case int:
		return t, nil
	case int64:
		return int(t), nil
	case float64:
		return int(t), nil
	default:
		return 0, fmt.Errorf("must be an integer")
	}
}

func asStringList(v any) ([]string, error) {
	arr, ok := v.([]any)
	if !ok {
		if ss, ok := v.([]string); ok {
			return ss, nil
		}
		return nil, fmt.Errorf("must be a list")
	}
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		s, ok := x.(string)
		if !ok || s == "" {
			return nil, fmt.Errorf("must contain non-empty strings")
		}
		out = append(out, s)
	}
	return out, nil
}

// HasDuplicateKeys detects exact duplicate keys in a JSON object. YAML policy
// files are expected to use the simple block form; JSON policies get the same
// defensive check as the sidecar.
func HasDuplicateKeys(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	var stack []map[string]bool
	var expectKey []bool
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				stack = append(stack, map[string]bool{})
				expectKey = append(expectKey, true)
			case '[':
				stack = append(stack, nil)
				expectKey = append(expectKey, false)
			default:
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
					expectKey = expectKey[:len(expectKey)-1]
				}
				if len(stack) > 0 && stack[len(stack)-1] != nil {
					expectKey[len(expectKey)-1] = true
				}
			}
		default:
			if len(stack) == 0 || stack[len(stack)-1] == nil {
				continue
			}
			if expectKey[len(expectKey)-1] {
				key, _ := t.(string)
				if stack[len(stack)-1][key] {
					return true
				}
				stack[len(stack)-1][key] = true
				expectKey[len(expectKey)-1] = false
			} else {
				expectKey[len(expectKey)-1] = true
			}
		}
	}
}

// --- minimal strict YAML parser for templates and generated policies ---

type yamlLine struct {
	indent int
	text   string
}

func parseYAMLText(text string) (any, error) {
	var lines []yamlLine
	for _, raw := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		raw = stripYAMLComment(raw)
		if strings.TrimSpace(raw) == "" {
			continue
		}
		indent := 0
		for indent < len(raw) && raw[indent] == ' ' {
			indent++
		}
		if indent < len(raw) && raw[indent] == '\t' {
			return nil, fmt.Errorf("tabs are not allowed for indentation")
		}
		lines = append(lines, yamlLine{indent: indent, text: strings.TrimSpace(raw)})
	}
	if len(lines) == 0 {
		return nil, fmt.Errorf("empty policy")
	}
	v, next, err := parseYAMLBlock(lines, 0, lines[0].indent)
	if err != nil {
		return nil, err
	}
	if next != len(lines) {
		return nil, fmt.Errorf("unexpected trailing YAML")
	}
	return v, nil
}

func stripYAMLComment(s string) string {
	inSingle, inDouble := false, false
	for i, r := range s {
		switch r {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
				return s[:i]
			}
		}
	}
	return s
}

func parseYAMLBlock(lines []yamlLine, pos, indent int) (any, int, error) {
	if pos >= len(lines) {
		return nil, pos, fmt.Errorf("unexpected end of YAML")
	}
	if lines[pos].indent != indent {
		return nil, pos, fmt.Errorf("bad indentation")
	}
	if strings.HasPrefix(lines[pos].text, "-") {
		return parseYAMLSequence(lines, pos, indent)
	}
	return parseYAMLMap(lines, pos, indent)
}

func parseYAMLMap(lines []yamlLine, pos, indent int) (any, int, error) {
	out := map[string]any{}
	for pos < len(lines) && lines[pos].indent == indent && !strings.HasPrefix(lines[pos].text, "-") {
		key, rest, err := splitYAMLKey(lines[pos].text)
		if err != nil {
			return nil, pos, err
		}
		if _, exists := out[key]; exists {
			return nil, pos, fmt.Errorf("duplicate key %q", key)
		}
		pos++
		if rest != "" {
			v, err := parseYAMLScalar(rest)
			if err != nil {
				return nil, pos, err
			}
			out[key] = v
			continue
		}
		if pos >= len(lines) || lines[pos].indent <= indent {
			out[key] = nil
			continue
		}
		v, next, err := parseYAMLBlock(lines, pos, lines[pos].indent)
		if err != nil {
			return nil, pos, err
		}
		out[key] = v
		pos = next
	}
	return out, pos, nil
}

func parseYAMLSequence(lines []yamlLine, pos, indent int) (any, int, error) {
	var out []any
	for pos < len(lines) && lines[pos].indent == indent && strings.HasPrefix(lines[pos].text, "-") {
		item := strings.TrimSpace(strings.TrimPrefix(lines[pos].text, "-"))
		if item == "" {
			return nil, pos, fmt.Errorf("empty sequence item")
		}
		if strings.Contains(item, ":") && !strings.ContainsAny(item, "\"'") {
			// A one-line mapping item.
			key, rest, err := splitYAMLKey(item)
			if err != nil {
				return nil, pos, err
			}
			m := map[string]any{}
			if rest == "" {
				return nil, pos, fmt.Errorf("nested sequence mappings are not supported")
			}
			v, err := parseYAMLScalar(rest)
			if err != nil {
				return nil, pos, err
			}
			m[key] = v
			out = append(out, m)
			pos++
			continue
		}
		v, err := parseYAMLScalar(item)
		if err != nil {
			return nil, pos, err
		}
		out = append(out, v)
		pos++
	}
	return out, pos, nil
}

func splitYAMLKey(s string) (string, string, error) {
	inSingle, inDouble := false, false
	for i, r := range s {
		switch r {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case ':':
			if !inSingle && !inDouble {
				key := strings.TrimSpace(s[:i])
				if key == "" {
					return "", "", fmt.Errorf("empty YAML key")
				}
				return key, strings.TrimSpace(s[i+1:]), nil
			}
		}
	}
	return "", "", fmt.Errorf("expected ':' in YAML mapping")
}

func parseYAMLScalar(s string) (any, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "null" || s == "~" {
		return nil, nil
	}
	if strings.HasPrefix(s, "[") {
		if !strings.HasSuffix(s, "]") {
			return nil, fmt.Errorf("unterminated flow sequence")
		}
		inner := strings.TrimSpace(s[1 : len(s)-1])
		if inner == "" {
			return []any{}, nil
		}
		var out []any
		for _, part := range strings.Split(inner, ",") {
			v, err := parseYAMLScalar(strings.TrimSpace(part))
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	}
	if strings.HasPrefix(s, "\"") {
		v, err := strconv.Unquote(s)
		if err != nil {
			return nil, err
		}
		return v, nil
	}
	if strings.HasPrefix(s, "'") && strings.HasSuffix(s, "'") && len(s) >= 2 {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), nil
	}
	switch s {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	if n, err := strconv.Atoi(s); err == nil {
		return n, nil
	}
	return s, nil
}

// --- signing helpers ---

// LoadPrivateKey reads an Ed25519 private key from PKCS#8 PEM or raw/seed bytes.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if block, _ := pem.Decode(data); block != nil {
		if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			if ed, ok := key.(ed25519.PrivateKey); ok {
				return ed, nil
			}
			return nil, fmt.Errorf("key is not Ed25519")
		}
		if len(block.Bytes) == ed25519.PrivateKeySize {
			return ed25519.PrivateKey(append([]byte(nil), block.Bytes...)), nil
		}
		if len(block.Bytes) == ed25519.SeedSize {
			return ed25519.NewKeyFromSeed(block.Bytes), nil
		}
	}
	raw := bytes.TrimSpace(data)
	if len(raw) == ed25519.PrivateKeySize {
		return ed25519.PrivateKey(append([]byte(nil), raw...)), nil
	}
	if len(raw) == ed25519.SeedSize {
		return ed25519.NewKeyFromSeed(raw), nil
	}
	return nil, fmt.Errorf("unsupported private key encoding")
}

// LoadPublicKey reads an Ed25519 public key from PKIX PEM or raw bytes.
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if block, _ := pem.Decode(data); block != nil {
		if key, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
			if ed, ok := key.(ed25519.PublicKey); ok {
				return ed, nil
			}
			return nil, fmt.Errorf("key is not Ed25519")
		}
		if len(block.Bytes) == ed25519.PublicKeySize {
			return ed25519.PublicKey(append([]byte(nil), block.Bytes...)), nil
		}
	}
	raw := bytes.TrimSpace(data)
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("unsupported public key encoding")
	}
	return ed25519.PublicKey(append([]byte(nil), raw...)), nil
}

// SignDetached writes a raw signature over the exact file bytes.
func SignDetached(path, keyPath string) error {
	key, err := LoadPrivateKey(keyPath)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return os.WriteFile(path+".sig", ed25519.Sign(key, data), 0o600)
}

// VerifyDetached verifies a raw detached signature.
func VerifyDetached(path, pubPath string) error {
	pub, err := LoadPublicKey(pubPath)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(path + ".sig")
	if err != nil {
		return err
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, data, sig) {
		return fmt.Errorf("signature does not verify")
	}
	return nil
}
