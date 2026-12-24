// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func securityScriptPaths(t *testing.T) (string, string, string) {
	t.Helper()
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	linuxDir := filepath.Join(filepath.Dir(source), "builtin_checks", "linux")
	return filepath.Join(linuxDir, "sshd_config.sh"), filepath.Join(linuxDir, "iptables_firewall.sh"), filepath.Join(linuxDir, "testdata")
}

func runCheckScript(t *testing.T, script string, env ...string) string {
	t.Helper()
	cmd := exec.Command("sh", script)
	cmd.Env = append(os.Environ(), env...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run %s: %v: %s", script, err, output)
	}
	return strings.TrimSpace(string(output))
}

func TestSSHDConfigFirstValueWins(t *testing.T) {
	ssh, _, fixtures := securityScriptPaths(t)
	got := runCheckScript(t, ssh, "SSHD_CONFIG_PATH="+filepath.Join(fixtures, "sshd-first-wins.conf"))
	if !strings.HasPrefix(got, `0 "Synapse: SSHD Config"`) || !strings.Contains(got, "PermitRootLogin=no") || !strings.Contains(got, "PasswordAuth=no") || strings.Contains(got, "root_login_yes=1") {
		t.Fatalf("unexpected output for first-value semantics: %s", got)
	}
}

func TestSSHDConfigMatchOnlyAppliesToConnections(t *testing.T) {
	ssh, _, fixtures := securityScriptPaths(t)
	// PermitRootLogin no fora do Match vale para todas as conexões; o "yes" dentro
	// de "Match User deploy" só vale para o usuário deploy e não é o valor global.
	got := runCheckScript(t, ssh, "SSHD_CONFIG_PATH="+filepath.Join(fixtures, "sshd-unresolved.conf"))
	if !strings.HasPrefix(got, `0 "Synapse: SSHD Config"`) || !strings.Contains(got, "PermitRootLogin=no") || strings.Contains(got, "UNKNOWN") {
		t.Fatalf("global value outside Match must be used: %s", got)
	}
}

func TestSSHDConfigResolvesRelativeInclude(t *testing.T) {
	ssh, _, _ := securityScriptPaths(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sshd_config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	main := "# padrão Ubuntu\nPermitRootLogin prohibit-password\nKbdInteractiveAuthentication no\n" +
		"Include sshd_config.d/*.conf\nMatch User deploy\n  PermitRootLogin yes\n"
	if err := os.WriteFile(filepath.Join(dir, "sshd_config"), []byte(main), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sshd_config.d", "50-cloud-init.conf"),
		[]byte("PasswordAuthentication no\nMaxAuthTries 4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := runCheckScript(t, ssh, "SSHD_CONFIG_PATH="+filepath.Join(dir, "sshd_config"), "SSHD_INCLUDE_BASE="+dir)
	if !strings.HasPrefix(got, `0 "Synapse: SSHD Config"`) || !strings.Contains(got, "PasswordAuth=no") ||
		!strings.Contains(got, "PermitRootLogin=prohibit-password") || strings.Contains(got, "bloco Match") {
		t.Fatalf("include must define the global value: %s", got)
	}
}

func TestSSHDConfigFirstValueWinsAcrossIncludeOrder(t *testing.T) {
	ssh, _, _ := securityScriptPaths(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sshd_config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	main := "PasswordAuthentication yes\nInclude sshd_config.d/*.conf\nPermitRootLogin no\n"
	if err := os.WriteFile(filepath.Join(dir, "sshd_config"), []byte(main), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sshd_config.d", "10-a.conf"), []byte("PasswordAuthentication no\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := runCheckScript(t, ssh, "SSHD_CONFIG_PATH="+filepath.Join(dir, "sshd_config"), "SSHD_INCLUDE_BASE="+dir)
	if !strings.Contains(got, "PasswordAuth=yes") || !strings.Contains(got, "PermitRootLogin=no") {
		t.Fatalf("first value must win (OpenSSH semantics): %s", got)
	}
}

func TestFirewallEmptyRulesIsWarn(t *testing.T) {
	_, firewall, _ := securityScriptPaths(t)
	bin := t.TempDir()
	for name, body := range map[string]string{
		"nft":       "#!/bin/sh\nexit 0\n",
		"iptables":  "#!/bin/sh\nexit 0\n",
		"ip6tables": "#!/bin/sh\nexit 0\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	got := runCheckScript(t, firewall, "PATH="+bin+":"+os.Getenv("PATH"))
	if !strings.HasPrefix(got, `1 "Synapse: Linux Firewall"`) || !strings.Contains(got, "firewall_rules=0") || !strings.Contains(got, "nftables/iptables") {
		t.Fatalf("empty firewall rules must be an explicit warning: %s", got)
	}
}

func TestFirewallFallsBackToIPTablesWhenNFTablesIsEmpty(t *testing.T) {
	_, firewall, _ := securityScriptPaths(t)
	bin := t.TempDir()
	for name, body := range map[string]string{
		"nft":       "#!/bin/sh\nexit 0\n",
		"iptables":  "#!/bin/sh\nprintf '%s\\n' '-P INPUT ACCEPT' '-A INPUT -p tcp --dport 22 -j ACCEPT'\n",
		"ip6tables": "#!/bin/sh\nexit 0\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	got := runCheckScript(t, firewall, "PATH="+bin+":"+os.Getenv("PATH"))
	if !strings.HasPrefix(got, `0 "Synapse: Linux Firewall"`) || !strings.Contains(got, "iptables ativo (1 regras)") {
		t.Fatalf("iptables rules must be detected when nftables is empty: %s", got)
	}
}

func TestFirewallDetectsIPv6IPTablesRules(t *testing.T) {
	_, firewall, _ := securityScriptPaths(t)
	bin := t.TempDir()
	for name, body := range map[string]string{
		"nft":       "#!/bin/sh\nexit 0\n",
		"iptables":  "#!/bin/sh\nexit 0\n",
		"ip6tables": "#!/bin/sh\nprintf '%s\\n' '-A INPUT -p tcp --dport 22 -j ACCEPT'\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	got := runCheckScript(t, firewall, "PATH="+bin+":"+os.Getenv("PATH"))
	if !strings.HasPrefix(got, `0 "Synapse: Linux Firewall"`) || !strings.Contains(got, "ip6tables ativo (1 regras)") {
		t.Fatalf("IPv6 iptables rules must be detected: %s", got)
	}
}

func TestFirewallPluginEmbeddedIncludesIPTablesFallback(t *testing.T) {
	for _, script := range ListEmbeddedPlatformScripts() {
		if script.Name != "iptables_firewall.sh" {
			continue
		}
		content := string(script.Content)
		for _, expected := range []string{"nft list ruleset", "for TOOL in iptables ip6tables", `OUTPUT=$("$TOOL" -S`, "nftables/iptables sem regras detectáveis"} {
			if !strings.Contains(content, expected) {
				t.Errorf("embedded firewall script is missing %q", expected)
			}
		}
		return
	}
	t.Fatal("Linux Firewall plugin was not embedded for this platform")
}

func TestFirewallBackendUnavailableIsUnknown(t *testing.T) {
	_, firewall, _ := securityScriptPaths(t)
	bin := t.TempDir()
	got := runCheckScript(t, firewall, "PATH="+bin)
	if !strings.HasPrefix(got, `3 "Synapse: Linux Firewall"`) || !strings.Contains(got, "firewall_rules=UNKNOWN") {
		t.Fatalf("unavailable firewall backends must be UNKNOWN, got: %s", got)
	}
}

func TestFirewallDetectsDefaultDropPolicyWithoutExplicitRules(t *testing.T) {
	_, firewall, _ := securityScriptPaths(t)
	bin := t.TempDir()
	for name, body := range map[string]string{
		"nft":       "#!/bin/sh\nexit 0\n",
		"iptables":  "#!/bin/sh\nprintf '%s\\n' '-P INPUT DROP' '-P FORWARD ACCEPT'\n",
		"ip6tables": "#!/bin/sh\nexit 0\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	got := runCheckScript(t, firewall, "PATH="+bin+":"+os.Getenv("PATH"))
	if !strings.HasPrefix(got, `0 "Synapse: Linux Firewall"`) || !strings.Contains(got, "firewall_rules=1") || !strings.Contains(got, "iptables ativo") {
		t.Fatalf("default DROP policy must count as active protection: %s", got)
	}
}

func TestFirewallDetectsNFTablesBaseChainPolicy(t *testing.T) {
	_, firewall, _ := securityScriptPaths(t)
	bin := t.TempDir()
	for name, body := range map[string]string{
		"nft":       "#!/bin/sh\nprintf '%s\\n' 'table inet filter {' ' chain input {' '  type filter hook input priority filter; policy drop;' ' }' '}'\n",
		"iptables":  "#!/bin/sh\nexit 0\n",
		"ip6tables": "#!/bin/sh\nexit 0\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	got := runCheckScript(t, firewall, "PATH="+bin+":"+os.Getenv("PATH"))
	if !strings.HasPrefix(got, `0 "Synapse: Linux Firewall"`) || !strings.Contains(got, "nftables ativo") || !strings.Contains(got, "firewall_rules=1") {
		t.Fatalf("nftables base-chain DROP policy must be recognized: %s", got)
	}
}

func TestFirewallDetectsNFTablesExplicitRule(t *testing.T) {
	_, firewall, _ := securityScriptPaths(t)
	bin := t.TempDir()
	for name, body := range map[string]string{
		"nft":       "#!/bin/sh\nprintf '%s\\n' 'table inet filter {' ' chain input {' '  type filter hook input priority filter; policy accept;' '  ct state established,related accept' ' }' '}'\n",
		"iptables":  "#!/bin/sh\nexit 0\n",
		"ip6tables": "#!/bin/sh\nexit 0\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	got := runCheckScript(t, firewall, "PATH="+bin+":"+os.Getenv("PATH"))
	if !strings.HasPrefix(got, `0 "Synapse: Linux Firewall"`) || !strings.Contains(got, "nftables ativo") || !strings.Contains(got, "firewall_rules=1") {
		t.Fatalf("explicit nftables accept rule must be recognized: %s", got)
	}
}

func TestFirewallEmbeddedScriptChecksDefaultPolicies(t *testing.T) {
	for _, script := range ListEmbeddedPlatformScripts() {
		if script.Name != "iptables_firewall.sh" {
			continue
		}
		content := string(script.Content)
		for _, expected := range []string{"policy[[:space:]]+(drop|reject)", "^-P[[:space:]]+[^[:space:]]+[[:space:]]+(DROP|REJECT)"} {
			if !strings.Contains(content, expected) {
				t.Errorf("embedded firewall script is missing default policy matcher %q", expected)
			}
		}
		return
	}
	t.Fatal("Linux Firewall plugin was not embedded for this platform")
}
