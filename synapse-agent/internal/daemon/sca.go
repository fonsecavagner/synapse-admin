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
	scaMinIntervalSeconds = 14400 // 6x/dia
	scaMaxIntervalSeconds = 86400 // 1x/dia (padrão)
)

// scaWindow devolve a janela horária local ativa (início, fim, true). Sem janela,
// janela inválida ou início igual ao fim, devolve false.
func scaWindow(p *config.SCAPolicy) (int, int, bool) {
	if p == nil || p.WindowStart == nil || p.WindowEnd == nil {
		return 0, 0, false
	}
	start, end := *p.WindowStart, *p.WindowEnd
	if start < 0 || start > 23 || end < 0 || end > 23 || start == end {
		return 0, 0, false
	}
	return start, end, true
}

// inSCAWindow informa se a hora local de t está dentro da janela [start, end).
func inSCAWindow(t time.Time, start, end int) bool {
	h := t.Hour()
	if start < end {
		return h >= start && h < end
	}
	return h >= start || h < end // atravessa a meia-noite
}

// nextWindowOpen devolve o instante em que a janela abre a partir de t (inclusive).
func nextWindowOpen(t time.Time, start int) time.Time {
	open := time.Date(t.Year(), t.Month(), t.Day(), start, 0, 0, 0, t.Location())
	if !t.Before(open) {
		open = open.AddDate(0, 0, 1)
	}
	return open
}

// scaInitialWindowDelay só posterga uma primeira coleta ainda não executada.
func scaInitialWindowDelay(now time.Time, p *config.SCAPolicy) (time.Time, bool) {
	start, end, ok := scaWindow(p)
	if !ok || inSCAWindow(now, start, end) {
		return now, false
	}
	return nextWindowOpen(now, start), true
}

// windowSpread espalha a coleta dentro da janela: até 1 hora ou até o tamanho da janela.
func windowSpread(start, end int) time.Duration {
	hours := end - start
	if hours <= 0 {
		hours += 24
	}
	limit := time.Duration(hours) * time.Hour
	if limit > time.Hour {
		limit = time.Hour
	}
	maxMinutes := int64(limit / time.Minute)
	if maxMinutes <= 0 {
		return 0
	}
	// O fim da janela é exclusivo; não sorteie o próprio limite.
	return time.Duration(rand.Int64N(maxMinutes)) * time.Minute
}

// scaNextRun mantém a cadência uniforme de 24 h/N. A janela é usada apenas
// para posicionar a primeira execução; não altera as recorrências.
func scaNextRun(now time.Time, iv time.Duration, p *config.SCAPolicy) time.Time {
	return now.Add(iv)
}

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
			intervalChanged := cfg.SCA.IntervalSeconds != p.IntervalSeconds
			vulnIntervalChanged := cfg.SCA.Vuln != nil && p.Vuln != nil &&
				cfg.SCA.Vuln.IntervalSeconds != p.Vuln.IntervalSeconds
			if intervalChanged {
				cfg.SCANextRunAt = 0
			}
			if vulnIntervalChanged {
				cfg.VulnNextRunAt = 0
			}
			cfg.SCA.IntervalSeconds = p.IntervalSeconds
			cfg.SCA.OS = p.OS
			cfg.SCA.Learning = p.Learning
			cfg.SCA.Profile, cfg.SCA.Profiles, cfg.SCA.Benchmark, cfg.SCA.Category = p.Profile, p.Profiles, p.Benchmark, p.Category
			cfg.SCA.Vuln = p.Vuln
			cfg.SCA.WindowStart, cfg.SCA.WindowEnd = p.WindowStart, p.WindowEnd
			vulnChanged := applySCAVulnPolicy(cfg, p)
			return intervalChanged || vulnIntervalChanged || vulnChanged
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
	if cfg.VulnNextRunAt != 0 && now.Unix() < cfg.VulnNextRunAt {
		return
	}
	if cfg.VulnLastRun == nil {
		if next, delayed := scaInitialWindowDelay(now, p); delayed {
			cfg.VulnNextRunAt = next.Unix()
			return
		}
	}
	inv := collector.CollectVulnInventory(ctx)
	cfg.VulnLastRun = &inv
	cfg.VulnNextRunAt = scaNextRun(now, vulnInterval(p), p).Unix()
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
	due := false
	platformChanged := cfg.SCALastRun != nil && cfg.SCALastRun.Platform != "" &&
		cfg.SCALastRun.Platform != collector.SCAPlatform()
	if cfg.SCALastRun == nil {
		due = cfg.SCANextRunAt == 0 || now.Unix() >= cfg.SCANextRunAt
	} else {
		due = platformChanged || cfg.SCALastRun.PolicyHash != p.RulesHash || now.Unix() >= cfg.SCANextRunAt
	}
	if !due {
		return
	}
	if cfg.SCALastRun == nil {
		if next, delayed := scaInitialWindowDelay(now, p); delayed {
			// Só a primeira execução aguarda a janela preferida.
			start, end, _ := scaWindow(p)
			next = next.Add(windowSpread(start, end))
			cfg.SCANextRunAt = next.Unix()
			if logger != nil {
				logger.Printf("SCA %02d:00-%02d:00: primeira coleta adiada para a janela preferida (%s)", start, end,
					next.Format(time.RFC3339))
			}
			return
		}
	}
	run := collector.RunSCA(ctx, *p)
	cfg.SCALastRun = &run
	cfg.SCANextRunAt = scaNextRun(now, iv, p).Unix()
	if logger != nil {
		extra := ""
		if run.Error != "" {
			extra = " · " + run.Error
		}
		logger.Printf("SCA %s: estado geral %s (%d regras, %d ms)%s", p.Profile, run.Overall, len(run.Results), run.DurationMs, extra)
	}
}
