//go:build !windows

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"synapse-agent/internal/config"
)

// TestSCACatalogLinuxRuns valida que todo o catálogo CIS L1 Linux executa no host
// real (somente leitura) e que cada regra retorna um resultado.
func TestSCACatalogLinuxRuns(t *testing.T) {
	raw, err := os.ReadFile("../../../sca/linux-cis-l1.json")
	if err != nil {
		t.Skipf("catálogo indisponível: %v", err)
	}
	var doc struct {
		Profile string            `json:"profile"`
		Rules   []json.RawMessage `json:"rules"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("catálogo inválido: %v", err)
	}
	pol := config.SCAPolicy{Profile: doc.Profile, RulesHash: "catalog", Learning: true, IntervalSeconds: 86400}
	for _, r := range doc.Rules {
		var rule config.SCARule
		if err := json.Unmarshal(r, &rule); err != nil {
			t.Fatalf("regra inválida: %v", err)
		}
		pol.Rules = append(pol.Rules, rule)
	}
	if _, err := buildSCAInput(pol); err != nil {
		t.Fatalf("buildSCAInput: %v", err)
	}
	start := time.Now()
	run := RunSCA(context.Background(), pol)
	t.Logf("catálogo: %d regras em %d ms · geral=%s · erro=%q", len(run.Results), time.Since(start).Milliseconds(), run.Overall, run.Error)
	for _, r := range run.Results {
		t.Logf("  %-12s %-7s %s", r.ID, r.Status, r.Summary)
	}
	if run.Error != "" {
		t.Fatalf("erro: %s", run.Error)
	}
	if len(run.Results) != len(pol.Rules) {
		t.Fatalf("resultados=%d regras=%d", len(run.Results), len(pol.Rules))
	}
}
