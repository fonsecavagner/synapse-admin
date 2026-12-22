// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestEnsureEmbeddedScriptsDirPrivateUniqueAndCleanable(t *testing.T) {
	first, err := ensureEmbeddedScriptsDir()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(first)
	second, err := ensureEmbeddedScriptsDir()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(second)
	if first == second {
		t.Fatalf("staging directories are not unique: %q", first)
	}
	for _, dir := range []string{first, second} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if !info.IsDir() {
			t.Fatalf("staging path is not a directory: %s", dir)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
			t.Errorf("staging directory permissions = %#o, want 0700", info.Mode().Perm())
		}
	}
	if err := os.RemoveAll(first); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(first); !os.IsNotExist(err) {
		t.Errorf("staging directory remains after cleanup, stat err = %v", err)
	}
}

func TestStageEmbeddedScriptDoesNotFollowOrReplaceSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := embeddedScriptItem{Name: "check.sh", Group: "linux", Content: []byte("replacement")}
	link := filepath.Join(dir, "linux_check.sh")
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable: %v", err)
		}
		t.Fatal(err)
	}
	if _, err := stageEmbeddedScript(dir, script, 0o700); err == nil {
		t.Fatal("staging unexpectedly accepted pre-existing symlink")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "unchanged" {
		t.Fatalf("symlink target modified: %q", got)
	}
}

func TestStageEmbeddedScriptCreatesExclusiveFile(t *testing.T) {
	dir := t.TempDir()
	script := embeddedScriptItem{Name: "check.sh", Group: "linux", Content: []byte("echo ok")}
	path, err := stageEmbeddedScript(dir, script, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(script.Content) {
		t.Fatalf("staged content = %q", got)
	}
	if _, err := stageEmbeddedScript(dir, script, 0o700); err == nil {
		t.Fatal("staging unexpectedly replaced an existing file")
	}
}
