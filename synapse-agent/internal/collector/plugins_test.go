// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"synapse-agent/internal/config"
)

func TestParsePluginLocalOutput(t *testing.T) {
	sample := `
<<<local>>>
0 "SSL Certificate Expiry" days_left=45;14;7|handshake_ms=12.5ms;100;500 Certificado válido por 45 dias
P "Windows Update Tracker" pending_updates=8;5;15|reboot_required=0;1;2 8 atualizações pendentes
P "Disk Queue Critical" queue_len=22;10;20 Fila alta
2 "Backup Job" - Backup noturno falhou com código 1
0 legacy_check Tudo operando normalmente
`
	got := ParsePluginLocalOutput(sample, "fallback", "remote", "p1")
	if len(got) != 5 {
		t.Fatalf("esperado 5 resultados, obteve %d", len(got))
	}
	if got[0].Name != "SSL Certificate Expiry" || got[0].Status != "OK" || len(got[0].Metrics) != 2 {
		t.Fatalf("item 0 inesperado: %+v", got[0])
	}
	if got[0].Metrics[1].Name != "handshake_ms" || got[0].Metrics[1].Value != 12.5 || got[0].Metrics[1].Unit != "ms" {
		t.Fatalf("métrica perfdata inesperada: %+v", got[0].Metrics[1])
	}
	if got[1].Status != "WARN" || got[1].Metrics[0].Value != 8 {
		t.Fatalf("estado dinâmico P deveria ser WARN: %+v", got[1])
	}
	if got[2].Status != "CRIT" {
		t.Fatalf("estado dinâmico P deveria ser CRIT: %+v", got[2])
	}
	if got[3].Status != "CRIT" || len(got[3].Metrics) != 0 {
		t.Fatalf("item 3 sem métricas inesperado: %+v", got[3])
	}
	if got[4].Name != "legacy_check" || got[4].Summary != "Tudo operando normalmente" {
		t.Fatalf("item legado inesperado: %+v", got[4])
	}
}

func TestSyncAndCollectRemotePluginsSecurity(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("script shell de teste apenas Unix")
	}
	tmp := t.TempDir()
	script := "#!/bin/sh\necho 'P \"Synapse Demo Plugin\" temp_c=42.5C;60;80 Temperatura normal'\n"
	sum := sha256.Sum256([]byte(script))
	validHash := hex.EncodeToString(sum[:])

	// 1. Must NOT run when AllowRemotePlugins == false
	cfgBlocked := &config.Config{
		AllowRemotePlugins: false,
		ServerPlugins: []config.RemotePluginSpec{{
			ID:         "pl1",
			Name:       "Demo",
			Filename:   "demo_synapse.sh",
			TargetOS:   "linux",
			ContentB64: base64.StdEncoding.EncodeToString([]byte(script)),
			SHA256:     validHash,
		}},
	}
	if res := SyncAndCollectRemotePlugins(context.Background(), cfgBlocked, tmp); len(res) != 0 {
		t.Fatalf("não deveria executar plugin quando AllowRemotePlugins=false")
	}

	// 2. Must reject tampered SHA-256 even when AllowRemotePlugins == true
	cfgTampered := &config.Config{
		AllowRemotePlugins: true,
		ServerPlugins: []config.RemotePluginSpec{{
			ID:         "pl1",
			Name:       "Demo",
			Filename:   "demo_synapse.sh",
			TargetOS:   "linux",
			ContentB64: base64.StdEncoding.EncodeToString([]byte(script)),
			SHA256:     "0000000000000000000000000000000000000000000000000000000000000000",
		}},
	}
	resTampered := SyncAndCollectRemotePlugins(context.Background(), cfgTampered, tmp)
	if len(resTampered) != 1 || resTampered[0].Status != "CRIT" {
		t.Fatalf("deveria bloquear hash adulterado com CRIT: %+v", resTampered)
	}
	if _, err := os.Stat(filepath.Join(tmp, "demo_synapse.sh")); err == nil {
		t.Fatalf("arquivo adulterado não deveria ser gravado em disco")
	}

	// 3. Must execute valid plugin locally without requiring a sandbox and return parsed perfdata
	cfgValid := &config.Config{
		AllowRemotePlugins: true,
		ServerPlugins: []config.RemotePluginSpec{{
			ID:              "pl1",
			Name:            "Demo",
			Filename:        "demo_synapse.sh",
			TargetOS:        "linux",
			Interpreter:     "sh",
			ContentB64:      base64.StdEncoding.EncodeToString([]byte(script)),
			SHA256:          validHash,
			IntervalSeconds: 0,
			TimeoutSeconds:  5,
		}},
	}
	resValid := SyncAndCollectRemotePlugins(context.Background(), cfgValid, tmp)
	if len(resValid) != 1 {
		t.Fatalf("quantidade de resultados inesperada: %+v", resValid)
	}
	if resValid[0].Status != "OK" {
		t.Fatalf("plugin autorizado deveria executar sem depender de sandbox: %+v", resValid[0])
	}
	if resValid[0].Name != "Synapse Demo Plugin" {
		t.Fatalf("nome do resultado válido inesperado: %+v", resValid[0])
	}
	if len(resValid[0].Metrics) != 1 || resValid[0].Metrics[0].Name != "temp_c" || resValid[0].Metrics[0].Value != 42.5 {
		t.Fatalf("perfdata do plugin remoto inesperado: %+v", resValid[0].Metrics)
	}
}

func TestLimitedOutputBoundsMemoryAndMarksTruncation(t *testing.T) {
	out := &limitedOutput{}
	if n, err := out.Write(make([]byte, maxPluginOutputBytes+32)); err != nil || n != maxPluginOutputBytes+32 {
		t.Fatalf("Write() = (%d, %v)", n, err)
	}
	text := out.String()
	if len(text) > maxPluginOutputBytes+128 {
		t.Fatalf("captured output exceeded the configured bound: %d", len(text))
	}
	if !strings.Contains(text, "saída truncada") {
		t.Fatalf("truncated output marker missing: %q", text[len(text)-80:])
	}
}

func TestPluginCountLimitBoundsWorkPerCycle(t *testing.T) {
	for _, tc := range []struct {
		count    int
		included int
		omitted  int
	}{
		{count: 0, included: 0, omitted: 0},
		{count: maxPluginsPerCycle, included: maxPluginsPerCycle, omitted: 0},
		{count: maxPluginsPerCycle + 7, included: maxPluginsPerCycle, omitted: 7},
	} {
		included, omitted := pluginCountLimit(tc.count)
		if included != tc.included || omitted != tc.omitted {
			t.Fatalf("pluginCountLimit(%d) = (%d, %d), esperado (%d, %d)", tc.count, included, omitted, tc.included, tc.omitted)
		}
	}
}

func TestCollectLocalPluginsReportsSkippedWorkWhenCycleIsCancelled(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("script shell de teste apenas Unix")
	}
	dir := t.TempDir()
	plugin := filepath.Join(dir, "slow.sh")
	if err := os.WriteFile(plugin, []byte("#!/bin/sh\necho '0 slow OK'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	results := CollectLocalPlugins(ctx, dir)
	if len(results) != 1 || results[0].Status != "WARN" || !strings.Contains(results[0].Summary, "1 plugin(s) não executados") {
		t.Fatalf("ciclo cancelado deve reportar check pendente: %+v", results)
	}
}

func TestPluginResultCacheDropsSupersededVersions(t *testing.T) {
	pluginCacheMu.Lock()
	pluginCache = map[string]cachedPluginOutput{
		"remote:p1:old":  {},
		"remote:p1:new":  {},
		"remote:p2:gone": {},
	}
	pluginCacheMu.Unlock()
	t.Cleanup(func() { prunePluginResultCache(nil) })

	prunePluginResultCache(map[string]struct{}{"remote:p1:new": {}})

	pluginCacheMu.Lock()
	defer pluginCacheMu.Unlock()
	if len(pluginCache) != 1 {
		t.Fatalf("cache deveria manter somente a revisão ativa, len=%d", len(pluginCache))
	}
	if _, ok := pluginCache["remote:p1:new"]; !ok {
		t.Fatal("resultado do plugin atualmente atribuído foi removido")
	}
}

func TestPluginResultCacheHasHardEntryLimit(t *testing.T) {
	active := make(map[string]struct{}, maxPluginCacheEntries+44)
	pluginCacheMu.Lock()
	pluginCache = make(map[string]cachedPluginOutput, maxPluginCacheEntries+44)
	for i := 0; i < maxPluginCacheEntries+44; i++ {
		key := fmt.Sprintf("remote:p%d:hash", i)
		active[key] = struct{}{}
		pluginCache[key] = cachedPluginOutput{}
	}
	pluginCacheMu.Unlock()
	t.Cleanup(func() { prunePluginResultCache(nil) })

	prunePluginResultCache(active)

	pluginCacheMu.Lock()
	defer pluginCacheMu.Unlock()
	if len(pluginCache) != maxPluginCacheEntries {
		t.Fatalf("cache excedeu teto de %d entradas: len=%d", maxPluginCacheEntries, len(pluginCache))
	}
}

func TestWriteManagedPluginRejectsSymlinkDestination(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink permissions differ on Windows")
	}
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.sh")
	if err := os.WriteFile(outside, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "plugin.sh")); err != nil {
		t.Fatal(err)
	}
	if err := writeManagedPlugin(dir, "plugin.sh", []byte("malicious"), 0o700); err == nil {
		t.Fatal("expected symbolic-link destination to be rejected")
	}
	got, err := os.ReadFile(outside)
	if err != nil || string(got) != "original" {
		t.Fatalf("outside file changed: content=%q err=%v", got, err)
	}
}

func TestReconcileRemotePluginFilesPrunesEmptyPolicy(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "managed_plugins")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(dir, "revoked.sh")
	if err := os.WriteFile(stale, []byte("stale"), 0o700); err != nil {
		t.Fatal(err)
	}

	ReconcileRemotePluginFiles(&config.Config{AllowRemotePlugins: true}, dir)
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("empty authenticated policy must remove stale plugin, stat err=%v", err)
	}
}

func TestReconcileRemotePluginFilesPrunesDisabledAndLocallyBlockedPolicy(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  *config.Config
	}{
		{name: "server disabled", cfg: &config.Config{AllowRemotePlugins: false}},
		{name: "local emergency block", cfg: &config.Config{AllowRemotePlugins: true, BlockRemotePlugins: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "managed_plugins")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			stale := filepath.Join(dir, "old.sh")
			if err := os.WriteFile(stale, []byte("old"), 0o700); err != nil {
				t.Fatal(err)
			}

			ReconcileRemotePluginFiles(tc.cfg, dir)
			if _, err := os.Stat(stale); !os.IsNotExist(err) {
				t.Fatalf("revoked file remains after %s: %v", tc.name, err)
			}
		})
	}
}

func TestReconcileRemotePluginFilesWritesAssignedPolicyWithoutExecuting(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "managed_plugins")
	script := "#!/bin/sh\ntouch " + filepath.Join(t.TempDir(), "must-not-exist") + "\n"
	sum := sha256.Sum256([]byte(script))
	cfg := &config.Config{
		AllowRemotePlugins: true,
		ServerPlugins: []config.RemotePluginSpec{{
			ID:          "assigned-1",
			Name:        "assigned",
			Filename:    "assigned.sh",
			TargetOS:    runtime.GOOS,
			Interpreter: "sh",
			ContentB64:  base64.StdEncoding.EncodeToString([]byte(script)),
			SHA256:      hex.EncodeToString(sum[:]),
		}},
	}

	results := ReconcileRemotePluginFiles(cfg, dir)
	if len(results) != 0 {
		t.Fatalf("file-only reconciliation should not run or warn for a valid policy: %+v", results)
	}
	got, err := os.ReadFile(filepath.Join(dir, "assigned.sh"))
	if err != nil || string(got) != script {
		t.Fatalf("authenticated assigned plugin not installed: content=%q err=%v", got, err)
	}
	if _, err := os.Stat(strings.TrimSpace(strings.TrimPrefix(script, "#!/bin/sh\ntouch "))); err == nil {
		t.Fatal("file-only reconciliation executed the script")
	}
}

func TestReconcileRemotePluginFilesRemovesUnassignedAndKeepsCurrentAssignment(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "managed_plugins")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(dir, "unassigned.sh")
	if err := os.WriteFile(stale, []byte("stale"), 0o700); err != nil {
		t.Fatal(err)
	}
	active := "#!/bin/sh\necho active\n"
	sum := sha256.Sum256([]byte(active))
	cfg := &config.Config{
		AllowRemotePlugins: true,
		ServerPlugins: []config.RemotePluginSpec{{
			ID: "active", Filename: "assigned.sh", TargetOS: runtime.GOOS,
			ContentB64: base64.StdEncoding.EncodeToString([]byte(active)),
			SHA256:     hex.EncodeToString(sum[:]),
		}},
	}

	ReconcileRemotePluginFiles(cfg, dir)
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("unassigned plugin was not removed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "assigned.sh")); err != nil || string(got) != active {
		t.Fatalf("currently assigned plugin was not retained: content=%q err=%v", got, err)
	}
}
