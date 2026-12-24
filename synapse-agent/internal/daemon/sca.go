// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package daemon

import (
	"context"
	"log"
	"math/rand/v2"
	"strings"
	"time"

	"synapse-agent/internal/collector"
	"synapse-agent/internal/config"
)

const (
	scaMinIntervalSeconds = 21600 // 4x/dia
	scaMaxIntervalSeconds = 86400 // 1x/dia (padrão)
	scaJitterMaxSeconds   = 900   // espalha execuções de agentes no mesmo horário
)

func scaInterval(p *config.SCAPolicy) time.Duration {
	iv := p.IntervalSeconds
	if iv < scaMinIntervalSeconds || iv > scaMaxIntervalSeconds {
		iv = scaMaxIntervalSeconds
	}
	return time.Duration(iv) * time.Second
}

// applySCAPolicy stores the server policy. A changed rule set (hash) schedules an
// immediate run; disabling SCA clears the last result so the server can prune it.
func applySCAPolicy(cfg *config.Config, p *config.SCAPolicy) bool {
	if p == nil || strings.TrimSpace(p.RulesHash) == "" {
		changed := cfg.SCA != nil || cfg.SCALastRun != nil || cfg.VulnLastRun != nil
		cfg.SCA, cfg.SCALastRun, cfg.SCANextRunAt = nil, nil, 0
		cfg.VulnLastRun, cfg.VulnNextRunAt, cfg.VulnHash = nil, 0, ""
		return changed
	}
	if p.Unchanged {
		// Servidor confirmou as mesmas regras: mantém a política selada local.
		if cfg.SCA != nil && cfg.SCA.RulesHash == p.RulesHash {
			cfg.SCA.IntervalSeconds = p.IntervalSeconds
			cfg.SCA.Learning = p.Learning
			cfg.SCA.Profile, cfg.SCA.Profiles, cfg.SCA.Benchmark, cfg.SCA.Category = p.Profile, p.Profiles, p.Benchmark, p.Category
			return applySCAVulnPolicy(cfg, p)
		}
		if cfg.SCA == nil {
			return false
		}
	}
	if len(p.Rules) == 0 {
		return applySCAVulnPolicy(cfg, p)
	}
	changed := cfg.SCA == nil || cfg.SCA.RulesHash != p.RulesHash
	p.Unchanged = false
	cfg.SCA = p
	if changed {
		cfg.SCANextRunAt = 0
	}
	if applySCAVulnPolicy(cfg, p) {
		changed = true
	}
	return changed
}

// applySCAVulnPolicy liga/desliga o inventário de pacotes. Mudanças na ativação
// agendam uma coleta imediata.
func applySCAVulnPolicy(cfg *config.Config, p *config.SCAPolicy) bool {
	enabled := p.Vuln != nil && p.Vuln.Enabled
	if !enabled {
		if cfg.VulnLastRun == nil && cfg.VulnHash == "" {
			return false
		}
		cfg.VulnLastRun, cfg.VulnNextRunAt, cfg.VulnHash = nil, 0, ""
		return true
	}
	if cfg.VulnHash != p.RulesHash || cfg.VulnLastRun == nil {
		cfg.VulnHash = p.RulesHash
		cfg.VulnNextRunAt = 0
		return true
	}
	return false
}

func vulnInterval(p *config.SCAPolicy) time.Duration {
	iv := scaMaxIntervalSeconds
	if p != nil && p.Vuln != nil && p.Vuln.IntervalSeconds >= scaMinIntervalSeconds && p.Vuln.IntervalSeconds <= scaMaxIntervalSeconds {
		iv = p.Vuln.IntervalSeconds
	}
	return time.Duration(iv) * time.Second
}

// maybeRunVuln coleta o inventário de pacotes quando a política de vulnerabilidades está ativa e vencida.
func maybeRunVuln(ctx context.Context, cfg *config.Config, logger *log.Logger) {
	p := cfg.SCA
	if p == nil || p.Vuln == nil || !p.Vuln.Enabled {
		return
	}
	now := time.Now()
	if cfg.VulnLastRun != nil && cfg.VulnNextRunAt == 0 {
		if t, err := time.Parse(time.RFC3339, cfg.VulnLastRun.CollectedAt); err == nil {
			cfg.VulnNextRunAt = t.Add(vulnInterval(p)).Unix()
		}
	}
	if cfg.VulnLastRun != nil && now.Unix() < cfg.VulnNextRunAt {
		return
	}
	inv := collector.CollectVulnInventory(ctx)
	cfg.VulnLastRun = &inv
	cfg.VulnNextRunAt = now.Add(vulnInterval(p)).Add(time.Duration(rand.Int64N(int64(scaJitterMaxSeconds))) * time.Second).Unix()
	if logger != nil {
		extra := ""
		if inv.Error != "" {
			extra = " · " + inv.Error
		}
		logger.Printf("VULN inventário: %d pacote(s) %s %s%s", len(inv.Packages), inv.Distro, inv.Release, extra)
	}
}

// maybeRunSCA executes the embedded read-only SCA collector when due. The result is
// persisted in config.json and sent in the "sca" field of the next telemetry push.
func maybeRunSCA(ctx context.Context, cfg *config.Config, logger *log.Logger) {
	p := cfg.SCA
	if p == nil || len(p.Rules) == 0 {
		return
	}
	now := time.Now()
	iv := scaInterval(p)
	if cfg.SCALastRun != nil && cfg.SCALastRun.PolicyHash == p.RulesHash && cfg.SCANextRunAt == 0 {
		if t, err := time.Parse(time.RFC3339, cfg.SCALastRun.EvaluatedAt); err == nil {
			cfg.SCANextRunAt = t.Add(iv).Unix()
		}
	}
	due := cfg.SCALastRun == nil || cfg.SCALastRun.PolicyHash != p.RulesHash || now.Unix() >= cfg.SCANextRunAt
	if !due {
		return
	}
	run := collector.RunSCA(ctx, *p)
	cfg.SCALastRun = &run
	cfg.SCANextRunAt = now.Add(iv).Add(time.Duration(rand.Int64N(int64(scaJitterMaxSeconds))) * time.Second).Unix()
	if logger != nil {
		extra := ""
		if run.Error != "" {
			extra = " · " + run.Error
		}
		logger.Printf("SCA %s: estado geral %s (%d regras, %d ms)%s", p.Profile, run.Overall, len(run.Results), run.DurationMs, extra)
	}
}
