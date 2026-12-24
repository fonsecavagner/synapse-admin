// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package scripts

import (
	_ "embed"
	"strings"
	"testing"

	"synapse-agent/internal/daemon"
)

//go:embed systemd/SynapseAgent.service
var systemdUnit string

// unitValue returns the last value of a key inside a systemd section ("" when absent).
func unitValue(unit, section, key string) string {
	current, value := "", ""
	for _, line := range strings.Split(unit, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			current = strings.Trim(line, "[]")
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") || current != section {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == key {
			value = strings.TrimSpace(v)
		}
	}
	return value
}

func TestSystemdUnitKeepsExecStart(t *testing.T) {
	if got := unitValue(systemdUnit, "Service", "ExecStart"); got != "/usr/local/bin/synapse-agent run --config /etc/synapse-agent/config.json" {
		t.Fatalf("ExecStart inesperado: %q", got)
	}
	if got := unitValue(systemdUnit, "Service", "Restart"); got != "always" {
		t.Fatalf("Restart inesperado: %q", got)
	}
}

func TestSystemdUnitHardening(t *testing.T) {
	service := "Service"
	want := map[string]string{
		"NoNewPrivileges":         "yes",
		"ProtectSystem":           "strict",
		"ProtectHome":             "read-only",
		"PrivateTmp":              "yes",
		"ProtectKernelTunables":   "yes",
		"ProtectKernelModules":    "yes",
		"ProtectKernelLogs":       "yes",
		"ProtectControlGroups":    "yes",
		"ProtectClock":            "yes",
		"ProtectHostname":         "yes",
		"LockPersonality":         "yes",
		"RestrictRealtime":        "yes",
		"RestrictSUIDSGID":        "yes",
		"SystemCallArchitectures": "native",
		"SystemCallFilter":        "@system-service",
		"SystemCallErrorNumber":   "EPERM",
		"RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6 AF_NETLINK",
	}
	for key, value := range want {
		if got := unitValue(systemdUnit, service, key); got != value {
			t.Errorf("%s = %q, esperado %q", key, got, value)
		}
	}
}

func TestSystemdUnitCapabilitiesAreMinimal(t *testing.T) {
	caps := strings.Fields(unitValue(systemdUnit, "Service", "CapabilityBoundingSet"))
	if len(caps) == 0 {
		t.Fatal("CapabilityBoundingSet ausente: o serviço herdaria todas as capacidades de root")
	}
	// CAPs que permitem carregar módulos, montar sistemas de arquivos, alterar o
	// relógio/kernel ou escapar da blindagem. CAP_SYS_RAWIO é permitida de
	// propósito (smartctl de discos SATA/SCSI).
	forbidden := map[string]bool{
		"CAP_SYS_MODULE": true, "CAP_SYS_BOOT": true,
		"CAP_SYS_ADMIN": true, "CAP_SYS_TIME": true, "CAP_SYS_PACCT": true,
		"CAP_SYS_TTY_CONFIG": true, "CAP_MAC_ADMIN": true, "CAP_MAC_OVERRIDE": true,
		"CAP_LEASE": true, "CAP_SYS_PTRACE~": true, "CAP_SETFCAP": true,
	}
	have := map[string]bool{}
	for _, c := range caps {
		if forbidden[c] {
			t.Errorf("capacidade perigosa liberada: %s", c)
		}
		have[c] = true
	}
	for _, need := range []string{"CAP_DAC_READ_SEARCH", "CAP_NET_ADMIN", "CAP_NET_RAW"} {
		if !have[need] {
			t.Errorf("capacidade necessária ausente: %s (SCA, SNMP e checks de rede quebrariam)", need)
		}
	}
}

func TestSystemdUnitWritePathsCoverAgentState(t *testing.T) {
	paths := strings.Fields(unitValue(systemdUnit, "Service", "ReadWritePaths"))
	for _, need := range []string{"/etc/synapse-agent", "/usr/local/bin"} {
		found := false
		for _, p := range paths {
			if p == need {
				found = true
			}
		}
		if !found {
			t.Errorf("ReadWritePaths sem %s (config, spool, plugins ou auto-atualização quebrariam)", need)
		}
	}
}

// TestHardenedUnitMatchesInstaller garante que a unidade gravada pelo
// "install-service" (embutida no Go) é idêntica à do install_linux.sh.
func TestHardenedUnitMatchesInstaller(t *testing.T) {
	rendered, err := daemon.RenderSystemdUnit("/usr/local/bin/synapse-agent", "/etc/synapse-agent/config.json")
	if err != nil {
		t.Fatalf("RenderSystemdUnit: %v", err)
	}
	if rendered != systemdUnit {
		t.Fatalf("unit embutido no Go divergiu de scripts/systemd/SynapseAgent.service")
	}
}

func TestRenderSystemdUnitUsesInstalledPaths(t *testing.T) {
	unit, err := daemon.RenderSystemdUnit("/opt/agente/synapse-agent", "/srv/synapse/config.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ExecStart=/opt/agente/synapse-agent run --config /srv/synapse/config.json",
		"WorkingDirectory=/srv/synapse",
		"ReadWritePaths=/srv/synapse /opt/agente /var/log /var/tmp /run",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit sem %q", want)
		}
	}
	if strings.Contains(unit, "{") {
		t.Error("placeholder não substituído")
	}
	for _, bad := range [][2]string{{"relative/bin", "/etc/x.json"}, {"/opt/a b", "/etc/x.json"}, {"/opt/a\nX=1", "/etc/x.json"}} {
		if _, err := daemon.RenderSystemdUnit(bad[0], bad[1]); err == nil {
			t.Errorf("aceitou caminho inválido %q", bad[0])
		}
	}
}
