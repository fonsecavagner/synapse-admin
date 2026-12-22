// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package main

import (
	"bytes"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"synapse-agent/internal/collector"
	"synapse-agent/internal/config"
	"synapse-agent/internal/localresults"
)

func captureChecksCommand(t *testing.T, args ...string) (string, error) {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stdout
	os.Stdout = writer
	commandErr := cmdChecks(args)
	_ = writer.Close()
	os.Stdout = previous
	output, readErr := io.ReadAll(reader)
	_ = reader.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	return string(output), commandErr
}

func prepareLocalReport(t *testing.T) string {
	t.Helper()
	configPath := filepath.Join(t.TempDir(), "config.json")
	key := bytes.Repeat([]byte{0x71}, 32)
	cfg := &config.Config{
		AgentUUID:       "cli-test-agent",
		SessionKeyB64:   base64.StdEncoding.EncodeToString(key),
		IntervalSeconds: 60,
	}
	if err := config.Save(configPath, cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}
	warn, crit := 10.0, 20.0
	payload := collector.Payload{
		AgentVersion: config.AgentVersion,
		OS:           "linux",
		Arch:         "amd64",
		CollectedAt:  "2026-12-21T03:10:00Z",
		CPU:          collector.CPUMetrics{Percent: 35, Cores: 4},
		Memory:       collector.MemoryMetrics{Percent: 50, UsedBytes: 500, TotalBytes: 1000},
		Services:     []collector.ServiceMetric{{Name: "postgresql", DisplayName: "PostgreSQL", Status: "running", Category: "Database"}},
		SNMPResults:  []collector.SNMPResult{{Name: "Switch A", Host: "192.0.2.20", Version: "v2c", Status: "OK", SysName: "switch-a"}},
		LocalPlugins: []collector.PluginResult{
			{Name: "Synapse: Firewall", Status: "WARN", Summary: "iptables policy needs review", Source: "builtin_synapse", Metrics: []collector.PluginMetric{{Name: "rules", Value: 12, Warn: &warn, Crit: &crit}}},
			{Name: "Custom disk check", Status: "CRIT", Summary: "volume almost full", Source: "remote", PluginID: "plugin-custom-1"},
			{Name: "API health", Status: "OK", Summary: "HTTP 200", Source: "rest_api"},
		},
	}
	if err := localresults.Save(configPath, payload, cfg); err != nil {
		t.Fatalf("save report: %v", err)
	}
	return configPath
}

func TestChecksResultsCLIListsAllCategoriesAndPluginMetrics(t *testing.T) {
	configPath := prepareLocalReport(t)
	output, err := captureChecksCommand(t, "results", "--config", configPath)
	if err != nil {
		t.Fatalf("cmdChecks() error = %v", err)
	}
	for _, want := range []string{
		"Synapse: Firewall", "iptables policy needs review", "rules=12", "warn=10", "crit=20",
		"Custom disk check", "plugin-custom-1", "API health", "Switch A", "PostgreSQL",
		"CPU", "Memória",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("text output missing %q:\n%s", want, output)
		}
	}
}

func TestChecksResultsCLIJSONIncludesCompleteCollectorPayload(t *testing.T) {
	configPath := prepareLocalReport(t)
	output, err := captureChecksCommand(t, "results", "--config", configPath, "--json")
	if err != nil {
		t.Fatalf("cmdChecks() JSON error = %v", err)
	}
	if !bytes.Contains([]byte(output), []byte(`"local_plugins"`)) ||
		!bytes.Contains([]byte(output), []byte(`"snmp_results"`)) ||
		!bytes.Contains([]byte(output), []byte(`"services"`)) ||
		!bytes.Contains([]byte(output), []byte(`"plugin-custom-1"`)) {
		t.Fatalf("JSON output does not contain the full collector payload:\n%s", output)
	}
}
