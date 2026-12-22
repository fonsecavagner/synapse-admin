// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package localresults

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"synapse-agent/internal/collector"
	"synapse-agent/internal/config"
)

func makeConfig(t *testing.T, path string, keyByte byte) *config.Config {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = keyByte
	}
	cfg := &config.Config{
		AgentUUID:       "agent-test-01",
		SessionKeyB64:   base64.StdEncoding.EncodeToString(key),
		IntervalSeconds: 60,
	}
	if err := config.Save(path, cfg); err != nil {
		t.Fatalf("save test config: %v", err)
	}
	return cfg
}

func samplePayload() collector.Payload {
	warn := 80.0
	crit := 95.0
	return collector.Payload{
		AgentVersion:   "1.2.1",
		OS:             "linux",
		Arch:           "amd64",
		CollectedAt:    "2026-12-21T03:00:00Z",
		UptimeSeconds:  1200,
		CPU:            collector.CPUMetrics{Percent: 77, Cores: 8, Load1m: 1.2},
		Memory:         collector.MemoryMetrics{Percent: 63, UsedBytes: 630, TotalBytes: 1000},
		Disks:          []collector.DiskMetric{{Device: "/dev/vda1", Mountpoint: "/", Fstype: "ext4", TotalBytes: 1000, UsedBytes: 800, Percent: 80}},
		Network:        collector.NetworkMetrics{RxBytesPerSec: 100, TxBytesPerSec: 50, Interfaces: []collector.NetIfStats{{Name: "eth0", BytesRecv: 1000, BytesSent: 500}}},
		TCPConnections: collector.TCPMetrics{Established: 3, Listen: 4, Total: 7},
		Services:       []collector.ServiceMetric{{Name: "sshd", DisplayName: "SSH daemon", Status: "running", Category: "Remote access", StartType: "enabled"}},
		Processes:      collector.ProcessMetrics{TotalCount: 10, TopCPU: []collector.ProcessEntry{{PID: 123, Name: "worker", CPUPercent: 12}}},
		Hardware:       &collector.HardwareInfo{Hostname: "host-private", SerialNumber: "SERIAL-PRIVATE"},
		SNMPResults:    []collector.SNMPResult{{Name: "Switch core", Host: "192.0.2.10", Version: "v3", Status: "OK", SysName: "switch-01", SysUptimeSeconds: 400, Interfaces: []collector.SNMPInterface{{Index: 1, Name: "uplink", OperStatus: "up"}}}},
		LocalPlugins: []collector.PluginResult{
			{Name: "Synapse: Linux Firewall", Status: "WARN", Summary: "policy missing", Source: "builtin_synapse", Metrics: []collector.PluginMetric{{Name: "rules", Value: 3, Warn: &warn, Crit: &crit}}},
			{Name: "Custom Disk Check", Status: "CRIT", Summary: "space critical", Source: "remote", PluginID: "plugin-42"},
			{Name: "REST API health", Status: "OK", Summary: "HTTP 200", Source: "rest_api"},
		},
		CollectorMetrics: &collector.CollectorMetrics{Goroutines: 4, NumChecks: 5, DurationMs: 90},
	}
}

func TestSaveAndLoadCompleteLocalReport(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.json")
	cfg := makeConfig(t, configPath, 0x31)
	payload := samplePayload()
	if err := Save(configPath, payload, cfg); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	report, err := Load(configPath)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if report.Version != CurrentVersion || report.CollectedAt != payload.CollectedAt {
		t.Fatalf("unexpected report metadata: %#v", report)
	}
	if report.Telemetry.AgentVersion != payload.AgentVersion || report.Telemetry.Hardware == nil || report.Telemetry.Hardware.SerialNumber != "SERIAL-PRIVATE" {
		t.Fatalf("full telemetry snapshot was not preserved: %#v", report.Telemetry)
	}
	if len(report.Telemetry.LocalPlugins) != 3 || report.Telemetry.SNMPResults[0].Name != "Switch core" || report.Telemetry.Services[0].Name != "sshd" {
		t.Fatalf("plugin, SNMP or service results missing: %#v", report.Telemetry)
	}
	found := map[string]bool{}
	for _, item := range report.Items {
		found[item.Type+":"+item.Name] = true
	}
	for _, want := range []string{"plugin:Synapse: Linux Firewall", "plugin:Custom Disk Check", "plugin:REST API health", "snmp:Switch core", "service:SSH daemon", "disk:/", "system:CPU", "interface:eth0"} {
		if !found[want] {
			t.Errorf("normalized item %q missing", want)
		}
	}
	var customPlugin *Result
	for i := range report.Items {
		if report.Items[i].Name == "Custom Disk Check" {
			customPlugin = &report.Items[i]
		}
	}
	if customPlugin == nil || customPlugin.Source != "remote" || customPlugin.PluginID != "plugin-42" {
		t.Fatalf("remote plugin attribution missing: %#v", customPlugin)
	}

	data, err := os.ReadFile(Path(configPath))
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	for _, plaintext := range []string{"space critical", "SERIAL-PRIVATE", "host-private", "policy-fingerprint"} {
		if strings.Contains(string(data), plaintext) {
			t.Fatalf("report file leaks plaintext value %q", plaintext)
		}
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(Path(configPath))
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("report mode = %04o; want 0600", got)
		}
	}
}

func TestSaveOverwritesReportWithLatestCollection(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.json")
	cfg := makeConfig(t, configPath, 0x32)
	if err := Save(configPath, samplePayload(), cfg); err != nil {
		t.Fatal(err)
	}
	latest := collector.Payload{CollectedAt: "2026-12-21T03:05:00Z"}
	if err := Save(configPath, latest, cfg); err != nil {
		t.Fatal(err)
	}
	report, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if report.CollectedAt != latest.CollectedAt || report.Telemetry.CollectedAt != latest.CollectedAt || len(report.Items) < 1 {
		t.Fatalf("latest telemetry snapshot was not stored: %#v", report)
	}
}

func TestLoadRejectsSymlinkTamperingAndWrongKey(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.json")
	cfg := makeConfig(t, configPath, 0x33)
	target := filepath.Join(dir, "target.json")
	if err := os.WriteFile(target, []byte(`{"version":1,"ciphertext_b64":"not-a-report"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, Path(configPath)); err == nil {
		if _, err := Load(configPath); err == nil {
			t.Fatal("Load() accepted a symlink report")
		}
		if err := os.Remove(Path(configPath)); err != nil {
			t.Fatal(err)
		}
	}

	payload := samplePayload()
	if err := Save(configPath, payload, cfg); err != nil {
		t.Fatal(err)
	}
	sealedBytes, err := os.ReadFile(Path(configPath))
	if err != nil {
		t.Fatal(err)
	}
	sealedBytes[len(sealedBytes)/2] ^= 1
	if err := os.WriteFile(Path(configPath), sealedBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(configPath); err == nil {
		t.Fatal("Load() accepted a tampered report")
	}
	if err := Save(configPath, payload, cfg); err != nil {
		t.Fatal(err)
	}
	wrongKey := makeConfig(t, configPath, 0x34)
	if _, err := Load(configPath); err == nil || wrongKey.AgentUUID == "" {
		t.Fatal("Load() accepted report encrypted with a different agent session key")
	}
}

func TestSaveRequiresTimestampAndSessionKey(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.json")
	cfg := &config.Config{AgentUUID: "agent-test-01"}
	if err := Save(configPath, collector.Payload{}, cfg); err == nil {
		t.Fatal("Save() accepted missing session key and timestamp")
	}
	cfg.SessionKeyB64 = base64.StdEncoding.EncodeToString(make([]byte, 32))
	if err := Save(configPath, collector.Payload{}, cfg); err == nil {
		t.Fatal("Save() accepted a snapshot without collected_at")
	}
}
