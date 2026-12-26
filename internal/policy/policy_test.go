// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func makeTestKeyPair(dir string) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	pkix, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "key.pem"),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "key.pub"),
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkix}), 0o600)
}

func TestTemplatesParse(t *testing.T) {
	root := filepath.Join("..", "..", "templates")
	files, err := filepath.Glob(filepath.Join(root, "*.yaml"))
	if err != nil || len(files) != 4 {
		t.Fatalf("templates = %v err=%v", files, err)
	}
	for _, file := range files {
		pf, err := LoadFile(file)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if len(pf.Servers) != 1 {
			t.Fatalf("%s: servers = %d", file, len(pf.Servers))
		}
		for _, srv := range pf.Servers {
			for name, tool := range srv.Tools {
				if !Classes[tool.Class] {
					t.Fatalf("%s: %s has bad class %q", file, name, tool.Class)
				}
			}
		}
	}
}

func TestStrictUnknownAndDuplicate(t *testing.T) {
	if _, err := Parse([]byte("version: 1\nunknown: true\n")); err == nil {
		t.Fatal("unknown field accepted")
	}
	if _, err := Parse([]byte("version: 1\nversion: 1\n")); err == nil {
		t.Fatal("duplicate YAML key accepted")
	}
	if _, err := Parse([]byte(`{"version":1,"servers":{},"bogus":1}`)); err == nil {
		t.Fatal("unknown JSON field accepted")
	}
}

func TestLocalStoredKeysPolicyValidation(t *testing.T) {
	valid := `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys: ["to"]
`
	pf, err := Parse([]byte(valid))
	if err != nil {
		t.Fatalf("valid local_stored_keys policy rejected: %v", err)
	}
	got := pf.Servers["mail"].Tools["create_draft"].LocalStoredKeys
	if len(got) != 1 || got[0] != "to" {
		t.Fatalf("local_stored_keys was not preserved: %v", got)
	}
	cases := map[string]string{
		"local_only removed": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_only: true
`,
		"legacy write": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write
        allow_paths: ["drafts"]
        local_stored_keys: ["to"]
`,
		"high impact": `version: 1
servers:
  mail:
    tools:
      send_email:
        class: write_high_impact
        allow_paths: ["drafts"]
        local_stored_keys: ["to"]
`,
		"egress": `version: 1
servers:
  mail:
    tools:
      send_email:
        class: egress_external
        local_stored_keys: ["to"]
`,
		"read": `version: 1
servers:
  mail:
    tools:
      get_message:
        class: read_untrusted
        local_stored_keys: ["to"]
`,
		"exec": `version: 1
servers:
  mail:
    tools:
      run:
        class: exec
        local_stored_keys: ["to"]
`,
		"no allow paths": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        local_stored_keys: ["to"]
`,
		"empty list": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys: []
`,
		"null": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys: null
`,
		"scalar string": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys: to
`,
		"non string entry": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys: [1]
`,
		"empty key": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys: [""]
`,
		"duplicate key": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys: ["to", "to"]
`,
		"unsupported url": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys: ["url"]
`,
		"unsupported webhook": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys: ["webhook"]
`,
		"unsupported upload": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys: ["upload"]
`,
		"unsupported recipient": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys: ["recipient"]
`,
		"uppercase alias": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys: ["TO"]
`,
		"surrounding space": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys: [" to"]
`,
		"invisible character": "version: 1\nservers:\n  mail:\n    tools:\n      create_draft:\n        class: write_scoped\n        allow_paths: [\"drafts\"]\n        local_stored_keys: [\"to\\u200b\"]\n",
		"path_keys conflict": `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        path_keys: ["to"]
        local_stored_keys: ["to"]
`,
	}
	for name, text := range cases {
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("invalid local_stored_keys policy accepted: %s", name)
		}
	}
}

func TestSignedLocalStoredKeysPolicyAndTamper(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	policyText := `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys: ["to"]
`
	if err := os.WriteFile(path, []byte(policyText), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := makeTestKeyPair(dir); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "key.pem")
	pub := filepath.Join(dir, "key.pub")
	if err := SignDetached(path, key); err != nil {
		t.Fatal(err)
	}
	if err := VerifyDetached(path, pub); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); err != nil {
		t.Fatalf("signed local_stored_keys policy did not parse: %v", err)
	}
	// A one-field change to the stored key list must invalidate the signature.
	tampered := `version: 1
servers:
  mail:
    tools:
      create_draft:
        class: write_scoped
        allow_paths: ["drafts"]
        local_stored_keys: ["url"]
`
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyDetached(path, pub); err == nil {
		t.Fatal("tampered local_stored_keys policy verified")
	}
	if _, err := LoadFile(path); err == nil {
		t.Fatal("tampered local_stored_keys policy parsed")
	}
}

func TestSigningRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(path, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Generate a PEM key using the same stdlib primitives as the CLI.
	if err := makeTestKeyPair(dir); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "key.pem")
	pub := filepath.Join(dir, "key.pub")
	if err := SignDetached(path, key); err != nil {
		t.Fatal(err)
	}
	if err := VerifyDetached(path, pub); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("version: 1\n# changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyDetached(path, pub); err == nil {
		t.Fatal("changed file verified")
	}
}
