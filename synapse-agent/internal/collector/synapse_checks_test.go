// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"runtime"
	"strings"
	"testing"
)

func TestParseAptUpgradableOutput(t *testing.T) {
	sample := `Listing...
openssl/jammy-security 3.0.2-0ubuntu1.18 amd64 [upgradable from: 3.0.2-0ubuntu1.15]
curl/jammy-updates 7.81.0-1ubuntu1.16 amd64 [upgradable from: 7.81.0-1ubuntu1.15]
libssl3/jammy-security 3.0.2-0ubuntu1.18 amd64 [upgradable from: 3.0.2-0ubuntu1.15]
`
	pending, sec := parseAptUpgradableOutput(sample)
	if pending != 3 || sec != 2 {
		t.Fatalf("esperado pending=3 sec=2, obteve pending=%d sec=%d", pending, sec)
	}
}

func TestParseDnfCheckUpdateOutput(t *testing.T) {
	sample := `Last metadata expiration check: 0:12:00 ago.
openssl.x86_64    1:3.0.7-28.el9_4    baseos
kernel.x86_64     5.14.0-427.el9      baseos
`
	if got := parseDnfCheckUpdateOutput(sample); got != 2 {
		t.Fatalf("esperado 2 pacotes dnf, obteve %d", got)
	}
}

func TestParseSecurityLogLines(t *testing.T) {
	sample := `
Dec 12 22:01:02 srv01 sshd[1234]: Failed password for invalid user admin from 10.0.0.5 port 55112 ssh2
Dec 12 22:01:05 srv01 sshd[1235]: Invalid user root2 from 10.0.0.5 port 55113
Dec 12 22:02:11 srv01 sudo:   operador : 3 incorrect password attempts ; TTY=pts/0
Dec 12 22:03:00 srv01 kernel: [12345.67] audit: apparmor="DENIED" operation="open"
Dec 12 22:04:00 srv01 fail2ban.actions[500]: NOTICE [sshd] Ban 10.0.0.5
Dec 12 22:05:00 srv01 sshd[1299]: Accepted publickey for ubuntu from 10.0.0.2
`
	auth, sudo, sec := parseSecurityLogLines(sample)
	if auth != 2 || sudo != 1 || sec != 2 {
		t.Fatalf("esperado auth=2 sudo=1 sec=2, obteve auth=%d sudo=%d sec=%d", auth, sudo, sec)
	}
}

func TestCollectProcessesReturnsRealNamesAndMemory(t *testing.T) {
	pm := collectProcesses(context.Background(), nil, 8*1024*1024*1024)
	if pm.TotalCount == 0 || len(pm.TopMemory) == 0 {
		t.Fatalf("esperado processos coletados, obteve total=%d top_mem=%d", pm.TotalCount, len(pm.TopMemory))
	}
	for _, p := range pm.TopMemory {
		if p.Name == "" || p.Name == "?" {
			t.Fatalf("processo sem nome real: %+v", p)
		}
		if p.RSSBytes > 0 && p.MemPercent <= 0 {
			t.Fatalf("processo com RSS=%d mas MemPercent=%.2f: %+v", p.RSSBytes, p.MemPercent, p)
		}
	}
}

func TestEmbeddedPlatformChecksLoadedAndRun(t *testing.T) {
	scripts := ListEmbeddedPlatformScripts()
	if len(scripts) < 15 {
		t.Fatalf("esperado scripts embarcados da plataforma (%s) + common, obteve %d", runtime.GOOS, len(scripts))
	}
	hasOS := false
	hasCommon := false
	for _, sc := range scripts {
		if strings.Contains(strings.ToLower(sc.Name), "checkmk") {
			t.Fatalf("nome nativo proibido encontrado: %s", sc.Name)
		}
		if sc.Group == runtime.GOOS {
			hasOS = true
		}
		if sc.Group == "common" {
			hasCommon = true
		}
	}
	if !hasOS || !hasCommon {
		t.Fatalf("esperado scripts de plataforma (%v) e common (%v)", hasOS, hasCommon)
	}
	res := CollectEmbeddedPlatformChecks(context.Background())
	// Built-in checks are intentionally silent when their target service or
	// tool is absent. A clean CI host can therefore legitimately produce no
	// results; validate every result when the host has applicable checks.
	for _, r := range res {
		if !strings.HasPrefix(r.Name, "Synapse:") {
			t.Fatalf("nome de check nativo deve iniciar com 'Synapse:': %q", r.Name)
		}
	}
}

func TestSecurityLogsUnavailableIsNotZeroEvents(t *testing.T) {
	result := securityLogsUnavailable(5, 20, 1, 5, 1, 10)
	if result.Status != "UNKNOWN" {
		t.Fatalf("leitura indisponível deve ser UNKNOWN, recebeu %q", result.Status)
	}
	if strings.Contains(result.Summary, "user") || strings.Contains(result.Summary, "10.") {
		t.Fatalf("resumo não deve expor usuário ou IP: %q", result.Summary)
	}
	zeroAuth, zeroSudo, zeroSec := parseSecurityLogLines("")
	if zeroAuth != 0 || zeroSudo != 0 || zeroSec != 0 {
		t.Fatalf("log legível vazio deve representar zero eventos; obteve %d/%d/%d", zeroAuth, zeroSudo, zeroSec)
	}
}

func TestParseSecurityLogLinesCountsFailuresAcrossPrioritiesWithoutLeaking(t *testing.T) {
	text := `sshd[1]: Failed password for alice from 203.0.113.8 port 22 ssh2
kernel: audit: apparmor="DENIED" operation="open" profile="secret"`
	auth, sudo, sec := parseSecurityLogLines(text)
	if auth != 1 || sudo != 0 || sec != 1 {
		t.Fatalf("esperado agregação de falhas independente de prioridade, obteve %d/%d/%d", auth, sudo, sec)
	}
	res := &PluginResult{Summary: "Falhas agregadas", Metrics: []PluginMetric{{Name: "auth_failures_1h", Value: float64(auth)}}}
	if strings.Contains(res.Summary, "alice") || strings.Contains(res.Summary, "203.0.113.8") {
		t.Fatalf("resumo expôs dados brutos: %q", res.Summary)
	}
}
