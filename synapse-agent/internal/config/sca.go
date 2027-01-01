// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package config

import "encoding/json"

// SCA (Security Configuration Assessment) - tipos compartilhados pelo agente.
//
// A política chega cifrada pelo canal autenticado do servidor (AES-GCM), fica
// selada em disco (sca_sealed_b64) e nunca contém segredos. O agente só executa
// o coletor embutido no próprio binário, alimentado por estas regras declarativas.

// SCARule é uma regra de avaliação do catálogo CIS Nível 1 enviada pelo servidor.
type SCARule struct {
	ID          string          `json:"id"`
	Profile     string          `json:"profile,omitempty"`
	Platforms   []string        `json:"platforms,omitempty"`
	CIS         string          `json:"cis,omitempty"`
	Title       string          `json:"title"`
	Kind        string          `json:"kind"`
	Severity    string          `json:"severity,omitempty"` // high, medium, low
	OnFail      string          `json:"on_fail,omitempty"`  // CRIT ou WARN
	Learnable   bool            `json:"learnable,omitempty"`
	Remediation string          `json:"remediation,omitempty"`
	Args        json.RawMessage `json:"args,omitempty"`
}

// SCAPolicy é a política de avaliação ativa no agente.
type SCAPolicy struct {
	OS              string         `json:"os,omitempty"` // linux ou windows; defesa adicional no agente
	Profile         string         `json:"profile"`      // ex.: linux-cis-l1 ou "linux-cis-l1+ssg-ubuntu2404-cis-l2"
	Profiles        []string       `json:"profiles,omitempty"`
	Benchmark       string         `json:"benchmark,omitempty"`
	Category        string         `json:"category,omitempty"`
	RulesHash       string         `json:"rules_hash"`
	IntervalSeconds int            `json:"interval_seconds"` // 14400 (6x/dia) .. 86400 (1x/dia)
	Learning        bool           `json:"learning"`
	Rules           []SCARule      `json:"rules"`
	Unchanged       bool           `json:"unchanged,omitempty"` // servidor confirma que as regras já estão aplicadas
	Vuln            *SCAVulnPolicy `json:"vuln,omitempty"`
	// Janela horária preferida para a primeira coleta (hora local do host, 0..23).
	// Ausente = qualquer horário. Fim menor que início atravessa a meia-noite.
	// Ex.: 1 e 5 → primeira coleta entre 01:00 e 04:59; recorrências mantêm seu intervalo.
	WindowStart *int `json:"window_start,omitempty"`
	WindowEnd   *int `json:"window_end,omitempty"`
}

// SCAVulnPolicy ativa o inventário de pacotes (vulnerabilidades conhecidas). O
// servidor compara o inventário com a base OSV; nada é instalado na máquina.
type SCAVulnPolicy struct {
	Enabled         bool `json:"enabled"`
	IntervalSeconds int  `json:"interval_seconds,omitempty"`
}

// VulnPackage é um pacote instalado (nome de origem quando disponível).
type VulnPackage struct {
	Name          string `json:"n"`
	Version       string `json:"v"`
	Source        string `json:"src,omitempty"`
	SourceVersion string `json:"sv,omitempty"`
}

// VulnInventory é o inventário enviado no campo "vuln" da telemetria.
type VulnInventory struct {
	Distro      string        `json:"distro"`
	Release     string        `json:"release"`
	CollectedAt string        `json:"collected_at"`
	Truncated   bool          `json:"truncated,omitempty"`
	Error       string        `json:"error,omitempty"`
	Packages    []VulnPackage `json:"packages"`
}

// SCAItemResult é o resultado de uma regra para a máquina.
type SCAItemResult struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`   // "SCA: <título>"
	Status       string   `json:"status"` // OK, WARN, CRIT, UNKNOWN
	Summary      string   `json:"summary"`
	Severity     string   `json:"severity,omitempty"`
	Learnable    bool     `json:"learnable,omitempty"`
	Remediation  string   `json:"remediation,omitempty"`
	Observations []string `json:"observations,omitempty"`
}

// SCARun é a última execução do coletor, persistida no config.json e enviada
// no campo "sca" da telemetria (separado dos plugins locais).
type SCARun struct {
	Profile               string   `json:"profile"`
	Profiles              []string `json:"profiles,omitempty"`
	Platform              string   `json:"platform,omitempty"`
	NotApplicable         bool     `json:"not_applicable,omitempty"`
	NotApplicableProfiles []string `json:"not_applicable_profiles,omitempty"`
	// SupportsDelta sinaliza que o agente aceita "unchanged" (regras já aplicadas).
	SupportsDelta bool            `json:"supports_delta,omitempty"`
	PolicyHash    string          `json:"policy_hash"`
	EvaluatedAt   string          `json:"evaluated_at"`
	DurationMs    int64           `json:"duration_ms"`
	Overall       string          `json:"overall"`
	Error         string          `json:"error,omitempty"`
	Results       []SCAItemResult `json:"results"`
}
