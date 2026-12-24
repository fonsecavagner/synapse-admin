// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package daemon

import (
	"fmt"
	"path/filepath"
	"strings"
)

// SystemdUnitPath is where the hardened systemd unit is written.
const SystemdUnitPath = "/etc/systemd/system/SynapseAgent.service"

// SystemdUnitTemplate is the hardened unit. It must stay identical to
// scripts/systemd/SynapseAgent.service (checked by TestHardenedUnitMatchesInstaller);
// {BIN}, {CFG} and {CONDDIR} are replaced with the installed paths.
const SystemdUnitTemplate = `# Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
# SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.
#
# Blindagem do serviço do agente (fase 1): o serviço continua com privilégio de
# root, mas com o mínimo de capacidades e de escrita no sistema de arquivos.
# Para liberar algo específico sem editar este arquivo, crie um drop-in:
#   sudo systemctl edit SynapseAgent.service
#   (ex.: CapabilityBoundingSet=... SystemCallFilter=... ReadWritePaths=/opt/meu-script)

[Unit]
Description=Synapse Admin Monitoring Agent
Documentation=https://github.com/fonsecavagner/synapse-admin
After=network-online.target
Wants=network-online.target
ConditionFileIsExecutable={BIN}

[Service]
Type=simple
User=root
WorkingDirectory={CONDDIR}
ExecStart={BIN} run --config {CFG}
Restart=always
RestartSec=120
UMask=0077

# --- Blindagem ---------------------------------------------------------------
# Processos e scripts do agente não ganham privilégio extra (setuid/sudo interno falham).
NoNewPrivileges=yes
# Capacidades mínimas: leitura privilegiada (/etc/shadow, SUID scan), rede
# (SNMP, checks TCP/TLS/HTTP, ping, nft/iptables list), processos (ps/ss -p),
# SMART de discos SATA/SCSI (smartctl -H/-A). SMART NVMe exige CAP_SYS_ADMIN
# via drop-in (systemctl edit SynapseAgent.service).
CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_FSETID CAP_KILL CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_SETGID CAP_SETUID CAP_SYS_CHROOT CAP_SYS_PTRACE CAP_SYS_RESOURCE CAP_SYS_RAWIO CAP_SYSLOG CAP_AUDIT_READ CAP_IPC_LOCK CAP_BLOCK_SUSPEND
# Todo o sistema de arquivos em modo somente leitura, exceto os caminhos abaixo.
ProtectSystem=strict
ReadWritePaths={CONDDIR} {BINDIR} /var/log /var/tmp /run
ProtectHome=read-only
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
`

// RenderSystemdUnit fills the template with the installed binary/config paths.
func RenderSystemdUnit(binPath, configPath string) (string, error) {
	binPath = strings.TrimSpace(binPath)
	configPath = strings.TrimSpace(configPath)
	if !filepath.IsAbs(binPath) || !filepath.IsAbs(configPath) {
		return "", fmt.Errorf("caminhos do binário e da configuração devem ser absolutos")
	}
	for _, p := range []string{binPath, configPath} {
		if strings.ContainsAny(p, " \t\n\"'\\") {
			return "", fmt.Errorf("caminho com caracteres não suportados no serviço: %q", p)
		}
	}
	unit := SystemdUnitTemplate
	for placeholder, value := range map[string]string{
		"{BIN}": binPath, "{CFG}": configPath,
		"{CONDDIR}": filepath.Dir(configPath), "{BINDIR}": filepath.Dir(binPath),
	} {
		unit = strings.ReplaceAll(unit, placeholder, value)
	}
	return unit, nil
}
