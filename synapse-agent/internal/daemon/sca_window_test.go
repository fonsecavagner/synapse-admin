// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package daemon

import (
	"testing"
	"time"

	"synapse-agent/internal/config"
)

func intPtr(v int) *int { return &v }

func windowPolicy(start, end int) *config.SCAPolicy {
	return &config.SCAPolicy{RulesHash: "h", WindowStart: intPtr(start), WindowEnd: intPtr(end)}
}

func TestSCAWindowParsing(t *testing.T) {
	if _, _, ok := scaWindow(nil); ok {
		t.Fatal("nil policy must disable the window")
	}
	if _, _, ok := scaWindow(&config.SCAPolicy{}); ok {
		t.Fatal("absent window must be disabled")
	}
	if _, _, ok := scaWindow(windowPolicy(3, 3)); ok {
		t.Fatal("start == end must disable the window")
	}
	if _, _, ok := scaWindow(windowPolicy(0, 30)); ok {
		t.Fatal("out-of-range hour must disable the window")
	}
	start, end, ok := scaWindow(windowPolicy(1, 5))
	if !ok || start != 1 || end != 5 {
		t.Fatalf("unexpected window %d %d %v", start, end, ok)
	}
}

func TestInSCAWindow(t *testing.T) {
	at := func(h, m int) time.Time { return time.Date(2026, 12, 24, h, m, 0, 0, time.Local) }
	cases := []struct {
		h, m, start, end int
		want             bool
	}{
		{0, 59, 1, 5, false},
		{1, 0, 1, 5, true},
		{4, 59, 1, 5, true},
		{5, 0, 1, 5, false},
		{23, 30, 22, 6, true},
		{0, 0, 22, 6, true},
		{5, 59, 22, 6, true},
		{6, 0, 22, 6, false},
		{12, 0, 22, 6, false},
	}
	for _, c := range cases {
		if got := inSCAWindow(at(c.h, c.m), c.start, c.end); got != c.want {
			t.Errorf("inSCAWindow(%02d:%02d, %d-%d) = %v, quer %v", c.h, c.m, c.start, c.end, got, c.want)
		}
	}
}

func TestNextWindowOpen(t *testing.T) {
	loc := time.Local
	base := time.Date(2026, 12, 24, 6, 30, 0, 0, loc)
	if got := nextWindowOpen(base, 1); !got.Equal(time.Date(2026, 12, 25, 1, 0, 0, 0, loc)) {
		t.Fatalf("after window open: got %v", got)
	}
	if got := nextWindowOpen(base, 22); !got.Equal(time.Date(2026, 12, 24, 22, 0, 0, 0, loc)) {
		t.Fatalf("before window open: got %v", got)
	}
}

func TestSCANextRunWithoutWindow(t *testing.T) {
	now := time.Now()
	next := scaNextRun(now, 24*time.Hour, &config.SCAPolicy{RulesHash: "h"})
	delta := next.Sub(now)
	if delta < 24*time.Hour || delta > 24*time.Hour+time.Duration(scaJitterMaxSeconds)*time.Second {
		t.Fatalf("unexpected next run delta %v", delta)
	}
}

func TestSCANextRunInsideWindow(t *testing.T) {
	// Execução às 02:00 com janela 01–05 e intervalo diário: o próximo candidato
	// (02:00 do dia seguinte) já cai na janela.
	loc := time.Local
	now := time.Date(2026, 12, 24, 2, 0, 0, 0, loc)
	next := scaNextRun(now, 24*time.Hour, windowPolicy(1, 5))
	if !inSCAWindow(next, 1, 5) {
		t.Fatalf("next run %v outside window", next)
	}
	if d := next.Sub(now); d < 24*time.Hour || d > 25*time.Hour {
		t.Fatalf("unexpected delta %v", d)
	}
}

func TestSCANextRunShorterIntervalLandsInWindow(t *testing.T) {
	// 4x/dia com janela de 4 h: cada execução acontece dentro da janela.
	loc := time.Local
	now := time.Date(2026, 12, 24, 3, 10, 0, 0, loc)
	next := scaNextRun(now, 6*time.Hour, windowPolicy(1, 5))
	if !inSCAWindow(next, 1, 5) || next.Day() != 25 {
		t.Fatalf("next run %v not in next day's window", next)
	}
	if d := next.Sub(now); d < 21*time.Hour+50*time.Minute || d > 22*time.Hour+50*time.Minute {
		t.Fatalf("unexpected delta %v", d)
	}
}

func TestSCANextRunCrossesMidnight(t *testing.T) {
	loc := time.Local
	now := time.Date(2026, 12, 24, 23, 30, 0, 0, loc)
	next := scaNextRun(now, time.Hour, windowPolicy(22, 6))
	if !inSCAWindow(next, 22, 6) {
		t.Fatalf("next run %v outside window", next)
	}
}

func TestWindowSpreadBounded(t *testing.T) {
	for i := 0; i < 200; i++ {
		if s := windowSpread(1, 5); s < 0 || s > time.Hour {
			t.Fatalf("spread out of range %v", s)
		}
		if s := windowSpread(23, 0); s < 0 || s > time.Hour {
			t.Fatalf("midnight spread out of range %v", s)
		}
	}
}

func TestApplyPolicyCopiesWindowOnUnchanged(t *testing.T) {
	cfg := &config.Config{SCA: &config.SCAPolicy{RulesHash: "h", IntervalSeconds: 86400, Rules: nil}}
	p := &config.SCAPolicy{RulesHash: "h", IntervalSeconds: 86400, Unchanged: true, WindowStart: intPtr(2), WindowEnd: intPtr(4)}
	if applySCAPolicy(cfg, p) {
		t.Fatal("unchanged policy should not report a change")
	}
	start, end, ok := scaWindow(cfg.SCA)
	if !ok || start != 2 || end != 4 {
		t.Fatalf("window not copied: %d %d %v", start, end, ok)
	}
}
