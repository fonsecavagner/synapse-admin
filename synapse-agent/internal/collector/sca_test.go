// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"synapse-agent/internal/config"
)

func TestBuildSCAInputSanitizes(t *testing.T) {
	pol := config.SCAPolicy{Rules: []config.SCARule{{
		ID: "X1", Title: "T\titulo\ncom|quebra", Kind: "file_perm", OnFail: "CRIT",
		Args: json.RawMessage(`{"paths":[{"path":"/etc/passwd","mode":["644","600"],"owner":"root"},{"path":"relativo","mode":"644","owner":"root"}]}`),
	}}}
	in, err := buildSCAInput(pol)
	if err != nil {
		t.Fatalf("buildSCAInput: %v", err)
	}
	if strings.Contains(strings.TrimSuffix(in, "\n"), "\tT") && strings.Contains(in, "\ncom") {
		t.Fatalf("valores não foram sanitizados: %q", in)
	}
	for _, line := range strings.Split(in, "\n") {
		if strings.Count(line, "\t") > 4 {
			t.Fatalf("linha com campos demais: %q", line)
		}
	}
	if !strings.Contains(in, "PERM\t644|600\troot\t/etc/passwd") {
		t.Fatalf("PERM ausente: %q", in)
	}
	if strings.Contains(in, "relativo") {
		t.Fatalf("caminho relativo deveria ser descartado: %q", in)
	}
	if !strings.HasSuffix(in, "END\n") {
		t.Fatalf("bloco sem END: %q", in)
	}
}

func TestBuildSCAInputRejectsBadArgs(t *testing.T) {
	pol := config.SCAPolicy{Rules: []config.SCARule{{ID: "X", Kind: "sysctl", Args: json.RawMessage(`{nao json`)}}}
	if _, err := buildSCAInput(pol); err == nil {
		t.Fatal("esperava erro para args inválidos")
	}
	if _, err := buildSCAInput(config.SCAPolicy{}); err == nil {
		t.Fatal("esperava erro para política sem regras")
	}
}

func TestRunSCAUnixFixture(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture POSIX")
	}
	root := t.TempDir()
	mk := func(rel, content string, mode os.FileMode) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	mk("etc/passwd", "root:x:0:0:root:/root:/bin/bash\nana:x:1000:1000::/home/ana:/bin/bash\n", 0o644)
	mk("etc/ssh/sshd_config", "PermitRootLogin yes\nMaxAuthTries 3\n", 0o600)
	mk("etc/login.defs", "PASS_MAX_DAYS\t99999\n", 0o644)
	t.Setenv("SCA_ROOT", root)
	pol := config.SCAPolicy{
		Profile: "linux-cis-l1", RulesHash: "abc", Learning: true,
		Rules: []config.SCARule{
			{ID: "T-PASSWD", Title: "Permissões de /etc/passwd", Kind: "file_perm", Severity: "high", OnFail: "WARN",
				Args: json.RawMessage(`{"paths":[{"path":"/etc/passwd","mode":"644","owner":"` + ownerName(t, root) + `"}]}`)},
			{ID: "T-SSH", Title: "SSH root login", Kind: "sshd_value", Severity: "high", OnFail: "CRIT",
				Args: json.RawMessage(`{"keys":{"PermitRootLogin":["no","prohibit-password"],"MaxAuthTries":["~1:4"]}}`)},
			{ID: "T-DEFS", Title: "login.defs", Kind: "login_defs", Severity: "medium", OnFail: "WARN",
				Args: json.RawMessage(`{"values":[{"key":"PASS_MAX_DAYS","op":"le","value":"365"}]}`)},
			{ID: "T-OBS", Title: "UID 0", Kind: "passwd_uid0", Learnable: true},
		},
	}
	run := RunSCA(context.Background(), pol)
	if run.Error != "" {
		t.Fatalf("erro: %s", run.Error)
	}
	if len(run.Results) != 4 {
		t.Fatalf("esperava 4 resultados, obteve %d", len(run.Results))
	}
	byID := map[string]config.SCAItemResult{}
	for _, r := range run.Results {
		byID[r.ID] = r
	}
	if byID["T-PASSWD"].Status != "OK" {
		t.Fatalf("T-PASSWD=%s: %s", byID["T-PASSWD"].Status, byID["T-PASSWD"].Summary)
	}
	if byID["T-SSH"].Status != "CRIT" {
		t.Fatalf("T-SSH=%s: %s", byID["T-SSH"].Status, byID["T-SSH"].Summary)
	}
	if byID["T-DEFS"].Status != "WARN" {
		t.Fatalf("T-DEFS=%s: %s", byID["T-DEFS"].Status, byID["T-DEFS"].Summary)
	}
	if byID["T-OBS"].Status != "OK" || byID["T-OBS"].Name != "SCA: UID 0" {
		t.Fatalf("T-OBS inesperado: %+v", byID["T-OBS"])
	}
	if run.Overall != "CRIT" {
		t.Fatalf("overall=%s", run.Overall)
	}
}

func ownerName(t *testing.T, root string) string {
	t.Helper()
	fi, err := os.Stat(filepath.Join(root, "etc/passwd"))
	if err != nil {
		t.Fatal(err)
	}
	_ = fi
	return currentUser(t)
}

func TestRunSCASSHDIncludeAndMatch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture POSIX")
	}
	root := t.TempDir()
	mk := func(rel, content string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Padrão Ubuntu/Debian: Include relativo + valores em sshd_config.d + Match.
	mk("etc/ssh/sshd_config", "PermitRootLogin prohibit-password\nInclude sshd_config.d/*.conf\nMaxAuthTries 6\nMatch User deploy\n  PermitRootLogin yes\n  MaxAuthTries 9\n")
	mk("etc/ssh/sshd_config.d/50-cloud-init.conf", "PasswordAuthentication no\nMaxAuthTries 4\n")
	t.Setenv("SCA_ROOT", root)
	pol := config.SCAPolicy{
		Profile: "linux-cis-l1", RulesHash: "abc",
		Rules: []config.SCARule{{ID: "LNX-5.1.9", Title: "SSH: MaxAuthTries <= 4", Kind: "sshd_value", Severity: "medium", OnFail: "WARN",
			Args: json.RawMessage(`{"file":"/etc/ssh/sshd_config","keys":{"MaxAuthTries":["~1:4"],"PermitRootLogin":["no","prohibit-password"]}}`)}},
	}
	run := RunSCA(context.Background(), pol)
	if run.Error != "" {
		t.Fatalf("erro: %s", run.Error)
	}
	if len(run.Results) != 1 || run.Results[0].Status != "OK" {
		t.Fatalf("esperava OK com valor do Include: %+v", run.Results)
	}
}
