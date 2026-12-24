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
	if p == nil || len(p.Rules) == 0 || strings.TrimSpace(p.RulesHash) == "" {
		changed := cfg.SCA != nil || cfg.SCALastRun != nil
		cfg.SCA, cfg.SCALastRun, cfg.SCANextRunAt = nil, nil, 0
		return changed
	}
	changed := cfg.SCA == nil || cfg.SCA.RulesHash != p.RulesHash
	cfg.SCA = p
	if changed {
		cfg.SCANextRunAt = 0
	}
	return changed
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
