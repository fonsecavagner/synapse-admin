// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestPerfdataDirectionInference(t *testing.T) {
	got := ParsePluginLocalOutput(`0 "x" cpu=95;80;95|free=5;20;10|one=3;5|two=0;0|errs=0;~0;~0`, "fb", "remote", "p")
	if len(got) != 1 || len(got[0].Metrics) != 5 {
		t.Fatalf("métricas inesperadas: %+v", got)
	}
	byName := map[string]PluginMetric{}
	for _, m := range got[0].Metrics {
		byName[m.Name] = m
	}
	want := map[string]string{"cpu": MetricDirMax, "free": MetricDirMin, "one": MetricDirMax, "two": MetricDirMax, "errs": MetricDirMin}
	for name, dir := range want {
		if byName[name].Dir != dir {
			t.Fatalf("métrica %s: direção %q, esperado %q", name, byName[name].Dir, dir)
		}
	}
	if byName["two"].Warn == nil || *byName["two"].Warn != 0 || byName["two"].Crit != nil {
		t.Fatalf("limiar zero com crit vazio deve ser mantido: %+v", byName["two"])
	}
	if byName["errs"].Crit == nil || *byName["errs"].Crit != 0 {
		t.Fatalf("limiar mínimo explícito com ~ não reconhecido: %+v", byName["errs"])
	}
}

func TestDynamicStatusRespectsDirection(t *testing.T) {
	cases := []struct {
		line string
		want string
	}{
		{`P "av" av_active_products=0;~0;~0 zero`, "CRIT"},
		{`P "av" av_active_products=1;~0;~0 ok`, "OK"},
		{`P "upd" updates_pending=0;5 ok`, "OK"},
		{`P "upd" updates_pending=6;5 warn`, "WARN"},
		{`P "free" free_gb=15;20;10 warn`, "WARN"},
		{`P "free" free_gb=5;20;10 crit`, "CRIT"},
		{`P "cpu" cpu=96;80;95 crit`, "CRIT"},
		{`P "reboot" reboot_required=0 ok`, "OK"},
	}
	for _, tc := range cases {
		got := ParsePluginLocalOutput(tc.line, "fb", "remote", "p")
		if len(got) != 1 || got[0].Status != tc.want {
			t.Fatalf("%q: estado %v, esperado %s", tc.line, got, tc.want)
		}
	}
}

func TestMetricDirIsSerializedForServer(t *testing.T) {
	got := ParsePluginLocalOutput(`0 "av" av_enabled=1;~0;~0 ok`, "fb", "remote", "p")
	raw, err := json.Marshal(got[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"dir":"min"`) {
		t.Fatalf("direção não enviada ao servidor: %s", raw)
	}
}

func TestWindowsAntivirusScriptCoversKnownProducts(t *testing.T) {
	script := ""
	for _, sc := range ListEmbeddedPlatformScripts() {
		if sc.Name == "win_av_status.ps1" {
			script = string(sc.Content)
		}
	}
	if script == "" {
		// Script só é embarcado em builds Windows; neste caso valida o arquivo fonte.
		raw, err := os.ReadFile("builtin_checks/windows/win_av_status.ps1")
		if err != nil {
			t.Fatalf("ler script: %v", err)
		}
		script = string(raw)
	}
	for _, vendor := range []string{"Sophos", "Bitdefender", "Kaspersky", "ESET", "CrowdStrike", "SentinelOne", "Get-MpComputerStatus", "root/SecurityCenter2"} {
		if !strings.Contains(script, vendor) {
			t.Fatalf("script de antivírus não cobre %s", vendor)
		}
	}
	if !strings.Contains(script, `"Synapse: Windows Antivirus"`) {
		t.Fatal("nome do item mudou; regras existentes referenciam 'Synapse: Windows Antivirus'")
	}
}
