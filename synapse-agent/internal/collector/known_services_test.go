// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import "testing"

func TestMatchKnownServicesLinuxAndWindows(t *testing.T) {
	cases := []struct {
		name string
		cat  string
	}{
		{"sshd.service", "Acesso Remoto"},
		{"nginx", "Web"},
		{"postgresql@16-main", "Banco de Dados"},
		{"docker", "Virtualização/Containers"},
		{"pvedaemon", "Virtualização/Containers"},
		{"NTDS", "Diretório/AD"},
		{"DNS", "Rede/DNS/DHCP"},
		{"DHCPServer", "Rede/DNS/DHCP"},
		{"W3SVC", "Web"},
		{"MSSQLSERVER", "Banco de Dados"},
		{"MSSQL$SQLEXPRESS", "Banco de Dados"},
		{"TermService", "Acesso Remoto"},
		{"VeeamBackupSvc", "Backup"},
		{"vmms", "Virtualização/Containers"},
		{"wg-quick@wg0", "Rede/VPN"},
	}
	for _, tc := range cases {
		spec, ok := MatchKnownService(tc.name)
		if !ok {
			t.Fatalf("serviço conhecido '%s' não foi reconhecido", tc.name)
		}
		if spec.Category != tc.cat {
			t.Fatalf("categoria inesperada para '%s': obtido '%s', esperado '%s'", tc.name, spec.Category, tc.cat)
		}
	}
}

func TestEnrichAndSelectIncludesStoppedKnownServices(t *testing.T) {
	raw := map[string]ServiceMetric{
		"postgresql": {Name: "postgresql", Status: "stopped"},
		"nginx":      {Name: "nginx", Status: "running"},
		"ntds":       {Name: "NTDS", Status: "running"},
		"randomapp":  {Name: "randomapp", Status: "stopped"},
	}
	selected := EnrichAndSelectServices(raw, []string{"nginx"})
	foundPG := false
	foundNTDS := false
	for _, sm := range selected {
		if sm.Name == "postgresql" {
			foundPG = true
			if !sm.Known || sm.Category != "Banco de Dados" {
				t.Fatalf("metadados de serviço conhecido incorretos: %+v", sm)
			}
		}
		if sm.Name == "NTDS" {
			foundNTDS = true
		}
		if sm.Name == "randomapp" {
			t.Fatalf("serviço desconhecido parado não deveria poluir a seleção automática")
		}
	}
	if !foundPG || !foundNTDS {
		t.Fatalf("serviços conhecidos esperados não foram selecionados (pg=%v, ntds=%v)", foundPG, foundNTDS)
	}
}
