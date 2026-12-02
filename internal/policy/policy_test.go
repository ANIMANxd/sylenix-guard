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
