// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultStateDirMigration(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	newDir := filepath.Join(home, ".sylenix")
	legacy := filepath.Join(home, ".sylenix-poc")

	got, err := defaultStateDir()
	if err != nil {
		t.Fatal(err)
	}
	if got != newDir {
		t.Fatalf("fresh state dir = %q, want %q", got, newDir)
	}
	if err := os.Mkdir(legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	got, err = defaultStateDir()
	if err != nil {
		t.Fatal(err)
	}
	if got != legacy {
		t.Fatalf("legacy state dir = %q, want %q", got, legacy)
	}
	if err := os.Mkdir(newDir, 0o700); err != nil {
		t.Fatal(err)
	}
	got, err = defaultStateDir()
	if err != nil {
		t.Fatal(err)
	}
	if got != newDir {
		t.Fatalf("both state dirs = %q, want %q", got, newDir)
	}
}
