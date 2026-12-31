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
		{0, 59, 1, 5, false}, {1, 0, 1, 5, true}, {4, 59, 1, 5, true}, {5, 0, 1, 5, false},
		{23, 30, 22, 6, true}, {0, 0, 22, 6, true}, {5, 59, 22, 6, true},
		{6, 0, 22, 6, false}, {12, 0, 22, 6, false},
	}
	for _, c := range cases {
		if got := inSCAWindow(at(c.h, c.m), c.start, c.end); got != c.want {
			t.Errorf("inSCAWindow(%02d:%02d, %d-%d) = %v, want %v", c.h, c.m, c.start, c.end, got, c.want)
		}
	}
}

func TestInitialWindowDelayOnlyBeforeFirstRun(t *testing.T) {
	loc := time.Local
	policy := windowPolicy(1, 5)
	inside := time.Date(2026, 12, 24, 2, 0, 0, 0, loc)
	if next, delayed := scaInitialWindowDelay(inside, policy); delayed || !next.Equal(inside) {
		t.Fatalf("first run inside preferred window must run now: %v, delayed=%v", next, delayed)
	}
	outside := time.Date(2026, 12, 24, 14, 0, 0, 0, loc)
	want := time.Date(2026, 12, 25, 1, 0, 0, 0, loc)
	if next, delayed := scaInitialWindowDelay(outside, policy); !delayed || !next.Equal(want) {
		t.Fatalf("first run outside window should wait until %v; got %v, delayed=%v", want, next, delayed)
	}
	if next, delayed := scaInitialWindowDelay(outside, &config.SCAPolicy{}); delayed || !next.Equal(outside) {
		t.Fatalf("disabled window must not delay first run: %v, delayed=%v", next, delayed)
	}
}

func TestNextWindowOpen(t *testing.T) {
	loc := time.Local
	base := time.Date(2026, 12, 24, 6, 30, 0, 0, loc)
	if got := nextWindowOpen(base, 1); !got.Equal(time.Date(2026, 12, 25, 1, 0, 0, 0, loc)) {
		t.Fatalf("after window: got %v", got)
	}
	if got := nextWindowOpen(base, 22); !got.Equal(time.Date(2026, 12, 24, 22, 0, 0, 0, loc)) {
		t.Fatalf("before window: got %v", got)
	}
}

func TestSCANextRunWithoutWindowIsExact(t *testing.T) {
	now := time.Date(2026, 12, 24, 2, 0, 0, 0, time.Local)
	if got, want := scaNextRun(now, 24*time.Hour, &config.SCAPolicy{}), now.Add(24*time.Hour); !got.Equal(want) {
		t.Fatalf("next run = %v, want exact interval %v", got, want)
	}
}

func TestThreeRunsPerDayStayEvenOutsidePreferredWindow(t *testing.T) {
	// 02:00 → 10:00 → 18:00, mesmo com janela preferida 01:00–05:00.
	loc := time.Local
	policy := windowPolicy(1, 5)
	current := time.Date(2026, 12, 24, 2, 0, 0, 0, loc)
	for _, expectedHour := range []int{10, 18} {
		current = scaNextRun(current, 8*time.Hour, policy)
		want := time.Date(2026, 12, 24, expectedHour, 0, 0, 0, loc)
		if !current.Equal(want) {
			t.Fatalf("next run = %v, want %v", current, want)
		}
	}
	if inSCAWindow(current, 1, 5) {
		t.Fatalf("18:00 should be allowed outside the preferred initial window")
	}
}

func TestSixRunsPerDayUseFourHourIntervals(t *testing.T) {
	loc := time.Local
	current := time.Date(2026, 12, 24, 2, 0, 0, 0, loc)
	for i := 0; i < 6; i++ {
		next := scaNextRun(current, 4*time.Hour, windowPolicy(1, 5))
		if d := next.Sub(current); d != 4*time.Hour {
			t.Fatalf("run %d interval = %v, want 4h", i+1, d)
		}
		current = next
	}
}

func TestMinimumIntervalSupportsSixRunsPerDay(t *testing.T) {
	if scaMinIntervalSeconds != 4*60*60 {
		t.Fatalf("minimum interval = %d, want 14400 seconds", scaMinIntervalSeconds)
	}
}

func TestWindowSpreadBounded(t *testing.T) {
	for i := 0; i < 200; i++ {
		if s := windowSpread(1, 5); s < 0 || s >= time.Hour {
			t.Fatalf("spread out of range %v", s)
		}
		if s := windowSpread(23, 0); s < 0 || s >= time.Hour {
			t.Fatalf("midnight spread out of range %v", s)
		}
	}
}

func TestApplyPolicyCopiesWindowOnUnchanged(t *testing.T) {
	cfg := &config.Config{SCA: &config.SCAPolicy{RulesHash: "h", IntervalSeconds: 86400}}
	p := &config.SCAPolicy{RulesHash: "h", IntervalSeconds: 86400, Unchanged: true, WindowStart: intPtr(2), WindowEnd: intPtr(4)}
	if applySCAPolicy(cfg, p) {
		t.Fatal("unchanged policy should not report a change")
	}
	start, end, ok := scaWindow(cfg.SCA)
	if !ok || start != 2 || end != 4 {
		t.Fatalf("window not copied: %d %d %v", start, end, ok)
	}
}

func TestApplyUnchangedPolicyRecomputesNextRunOnIntervalChange(t *testing.T) {
	cfg := &config.Config{
		SCA:          &config.SCAPolicy{RulesHash: "h", IntervalSeconds: 86400},
		SCANextRunAt: 200,
	}
	p := &config.SCAPolicy{RulesHash: "h", IntervalSeconds: 14400, Unchanged: true}
	applySCAPolicy(cfg, p)
	if cfg.SCANextRunAt != 0 {
		t.Fatalf("SCA next run must be recomputed on interval change, got %d", cfg.SCANextRunAt)
	}
}
