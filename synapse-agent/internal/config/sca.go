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
	Profile         string    `json:"profile"` // ex.: linux-cis-l1
	Benchmark       string    `json:"benchmark,omitempty"`
	RulesHash       string    `json:"rules_hash"`
	IntervalSeconds int       `json:"interval_seconds"` // 21600 (4x/dia) .. 86400 (1x/dia)
	Learning        bool      `json:"learning"`
	Rules           []SCARule `json:"rules"`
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
	Profile     string          `json:"profile"`
	PolicyHash  string          `json:"policy_hash"`
	EvaluatedAt string          `json:"evaluated_at"`
	DurationMs  int64           `json:"duration_ms"`
	Overall     string          `json:"overall"`
	Error       string          `json:"error,omitempty"`
	Results     []SCAItemResult `json:"results"`
}
