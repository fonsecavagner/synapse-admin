// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogPathForUsesConfigDirectory(t *testing.T) {
	if got := LogPathFor(filepath.Join("base", "SynapseAgent", "config.json")); got != filepath.Join("base", "SynapseAgent", "agent.log") {
		t.Fatalf("LogPathFor = %s", got)
	}
}

func TestRotatingFileRotatesAndKeepsBackups(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.log")
	rot, err := OpenRotatingFile(path, 200, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer rot.Close()
	if info, err := os.Stat(path); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("permissões do log devem ser 0600: %v %v", err, info.Mode().Perm())
	}
	for i := 0; i < 30; i++ {
		if _, err := rot.Write([]byte(strings.Repeat("x", 19) + "\n")); err != nil {
			t.Fatal(err)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() > 200 {
		t.Fatalf("log atual excedeu o limite: %d", info.Size())
	}
	for _, suffix := range []string{".1", ".2"} {
		if _, err := os.Stat(path + suffix); err != nil {
			t.Fatalf("backup %s ausente: %v", suffix, err)
		}
	}
	if _, err := os.Stat(path + ".3"); !os.IsNotExist(err) {
		t.Fatalf("não deveria manter mais que 2 backups: %v", err)
	}
}

func TestTailFileReturnsLastLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.log")
	var b strings.Builder
	for i := 0; i < 100; i++ {
		b.WriteString("linha " + strings.Repeat("a", 50) + "\n")
	}
	b.WriteString("ultima\n")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := TailFile(path, 3)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) != 3 || lines[2] != "ultima" {
		t.Fatalf("tail inesperado: %q", out)
	}
	if _, err := TailFile(filepath.Join(dir, "nao-existe.log"), 3); !os.IsNotExist(err) {
		t.Fatalf("arquivo ausente deveria retornar erro: %v", err)
	}
}
