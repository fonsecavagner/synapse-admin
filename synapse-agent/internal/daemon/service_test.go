// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package daemon

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"synapse-agent/internal/config"
)

func TestNextCycleDelayAddsRandomMillisecondsWithinBounds(t *testing.T) {
	base := 60 * time.Second
	max := 10 * time.Second
	cases := []struct {
		name string
		draw int64
		want time.Duration
	}{
		{name: "minimum", draw: 0, want: base},
		{name: "maximum", draw: 10_000, want: base + max},
		{name: "middle", draw: 1234, want: base + 1234*time.Millisecond},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := nextCycleDelay(base, max, func(n int64) int64 {
				if n != 10_001 {
					t.Fatalf("expected random bound 10001, got %d", n)
				}
				return tc.draw
			})
			if got != tc.want {
				t.Fatalf("nextCycleDelay() = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestNextCycleDelayZeroOrInvalidJitterSource(t *testing.T) {
	base := 30 * time.Second
	if got := nextCycleDelay(base, 0, func(int64) int64 { return 10 }); got != base {
		t.Fatalf("zero max jitter changed interval: %s", got)
	}
	if got := nextCycleDelay(base, time.Second, nil); got != base {
		t.Fatalf("nil random source changed interval: %s", got)
	}
	if got := nextCycleDelay(base, time.Second, func(int64) int64 { return 9999 }); got != base {
		t.Fatalf("out-of-range random value was not rejected: %s", got)
	}
}

func TestIsNewerAgentVersion(t *testing.T) {
	cases := []struct {
		current string
		target  string
		want    bool
	}{
		{current: "1.0.0", target: "1.0.1", want: true},
		{current: "1.9.9", target: "2.0.0", want: true},
		{current: "1.2.3", target: "1.2.3", want: false},
		{current: "1.2.3", target: "1.2.2", want: false},
		{current: "1.2.3", target: "latest", want: false},
		{current: "dev", target: "2.0.0", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.current+"_to_"+tc.target, func(t *testing.T) {
			if got := isNewerAgentVersion(tc.target, tc.current); got != tc.want {
				t.Fatalf("isNewerAgentVersion(%q, %q) = %t, want %t", tc.target, tc.current, got, tc.want)
			}
		})
	}
}

func TestApplyRemotePluginPolicyReconcilesAuthenticatedAssignment(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "managed_plugins")
	stale := filepath.Join(dir, "removed.sh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, []byte("stale"), 0o700); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\necho '0 probe OK'\n"
	sum := sha256.Sum256([]byte(script))
	cfg := &config.Config{ManagedPluginsDir: dir}

	applyRemotePluginPolicy(cfg, []config.RemotePluginSpec{{
		ID: "p1", Name: "probe", Filename: "active.sh", TargetOS: runtime.GOOS,
		Interpreter: "sh", ContentB64: base64.StdEncoding.EncodeToString([]byte(script)),
		SHA256: hex.EncodeToString(sum[:]),
	}}, dir)

	if !cfg.AllowRemotePlugins || len(cfg.ServerPlugins) != 1 {
		t.Fatalf("authenticated server assignment not enabled in config: allow=%t plugins=%d", cfg.AllowRemotePlugins, len(cfg.ServerPlugins))
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("plugin removed from policy was not pruned: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "active.sh")); err != nil || string(got) != script {
		t.Fatalf("assigned file was not synchronized: content=%q err=%v", got, err)
	}
}

func TestApplyRemotePluginPolicyEmptyListRevokesAndRemovesFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "managed_plugins")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(dir, "revoked.sh")
	if err := os.WriteFile(stale, []byte("stale"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{AllowRemotePlugins: true, ServerPlugins: []config.RemotePluginSpec{{ID: "old"}}}

	applyRemotePluginPolicy(cfg, nil, dir)

	if cfg.AllowRemotePlugins || len(cfg.ServerPlugins) != 0 {
		t.Fatalf("empty policy did not revoke prior assignment: allow=%t plugins=%d", cfg.AllowRemotePlugins, len(cfg.ServerPlugins))
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("revoked local file was not removed: %v", err)
	}
}

func TestApplyRemotePluginPolicyLocalBlockOverridesServerAssignment(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "managed_plugins")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(dir, "blocked.sh")
	if err := os.WriteFile(stale, []byte("stale"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{BlockRemotePlugins: true}

	applyRemotePluginPolicy(cfg, []config.RemotePluginSpec{{ID: "assigned"}}, dir)

	if cfg.AllowRemotePlugins || len(cfg.ServerPlugins) != 0 {
		t.Fatalf("local block did not override server policy: allow=%t plugins=%d", cfg.AllowRemotePlugins, len(cfg.ServerPlugins))
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("local block did not remove managed file: %v", err)
	}
}

func TestSafePolicyIntervalBounds(t *testing.T) {
	cases := []struct{ input, want int }{
		{14, config.DefaultIntervalSeconds}, {59, config.DefaultIntervalSeconds}, {60, 60}, {3600, 3600}, {3601, config.DefaultIntervalSeconds}, {0, config.DefaultIntervalSeconds}, {-1, config.DefaultIntervalSeconds},
	}
	for _, tc := range cases {
		if got := safePolicyInterval(tc.input); got != tc.want {
			t.Errorf("safePolicyInterval(%d)=%d, want %d", tc.input, got, tc.want)
		}
	}
}
