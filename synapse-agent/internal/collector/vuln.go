// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

// Inventário de pacotes para detecção de vulnerabilidades conhecidas (CVE).
//
// Somente leitura: consulta o gerenciador de pacotes (dpkg-query, rpm, apk) e a
// identificação da distribuição (/etc/os-release). A comparação com a base OSV
// é feita no servidor; nada é instalado nem baixado na máquina.

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"time"

	"synapse-agent/internal/config"
)

const (
	vulnMaxPackages   = 2500
	vulnExecTimeout   = 60 * time.Second
	vulnMaxOutputSize = 4 << 20
	vulnMaxFieldLen   = 120
)

type vulnDistro struct {
	ID, IDLike, VersionID string
}

func parseOSRelease(content string) vulnDistro {
	d := vulnDistro{}
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		switch strings.TrimSpace(key) {
		case "ID":
			d.ID = strings.ToLower(value)
		case "ID_LIKE":
			d.IDLike = strings.ToLower(value)
		case "VERSION_ID":
			d.VersionID = value
		}
	}
	return d
}

func vulnField(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\t", " ")
	if len(s) > vulnMaxFieldLen {
		s = s[:vulnMaxFieldLen]
	}
	return s
}

// parseDpkgLines converte "pkg\tver\tsource\t source_version" em pacotes.
func parseDpkgLines(lines []string, limit int) ([]config.VulnPackage, bool) {
	out := make([]config.VulnPackage, 0, 512)
	seen := map[string]struct{}{}
	truncated := false
	for _, line := range lines {
		parts := strings.Split(line, "\t")
		if len(parts) < 2 {
			continue
		}
		name, version := vulnField(parts[0]), vulnField(parts[1])
		if name == "" || version == "" {
			continue
		}
		source, sourceVersion := name, version
		if len(parts) > 2 && parts[2] != "" {
			source = vulnField(strings.TrimSpace(parts[2]))
		}
		if len(parts) > 3 && strings.TrimSpace(parts[3]) != "" {
			sourceVersion = vulnField(parts[3])
		}
		key := source + "\x00" + sourceVersion
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		if len(out) >= limit {
			truncated = true
			break
		}
		out = append(out, config.VulnPackage{Name: name, Version: version, Source: source, SourceVersion: sourceVersion})
	}
	return out, truncated
}

// parseRpmLines converte "NAME\tVERSION-RELEASE\tSOURCENAME\tEPOCH".
func parseRpmLines(lines []string, limit int) ([]config.VulnPackage, bool) {
	out := make([]config.VulnPackage, 0, 512)
	seen := map[string]struct{}{}
	truncated := false
	for _, line := range lines {
		parts := strings.Split(line, "\t")
		if len(parts) < 2 {
			continue
		}
		name, version := vulnField(parts[0]), vulnField(parts[1])
		if name == "" || version == "" {
			continue
		}
		source := name
		if len(parts) > 2 && parts[2] != "" && !strings.HasPrefix(parts[2], "(") {
			source = vulnField(parts[2])
		}
		epoch := ""
		if len(parts) > 3 && parts[3] != "" && parts[3] != "(none)" && parts[3] != "0" {
			epoch = vulnField(parts[3]) + ":"
		}
		key := source + "\x00" + epoch + version
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		if len(out) >= limit {
			truncated = true
			break
		}
		out = append(out, config.VulnPackage{Name: name, Version: epoch + version, Source: source, SourceVersion: epoch + version})
	}
	return out, truncated
}

// parseApkLines converte "musl-1.2.4-r0" em nome/versão.
func parseApkLines(lines []string, limit int) ([]config.VulnPackage, bool) {
	out := make([]config.VulnPackage, 0, 256)
	for _, line := range lines {
		line = vulnField(line)
		idx := strings.LastIndex(line, "-")
		if idx <= 0 || idx == len(line)-1 {
			continue
		}
		if len(out) >= limit {
			return out, true
		}
		out = append(out, config.VulnPackage{Name: line[:idx], Version: line[idx+1:]})
	}
	return out, false
}

// rpmSourceName devolve o nome do pacote de origem a partir do SOURCERPM.
func rpmSourceName(srpm string) string {
	srpm = strings.TrimSuffix(strings.TrimSpace(srpm), ".src.rpm")
	for i := 1; i < len(srpm); i++ {
		if srpm[i] == '-' && srpm[i-1] != '-' && srpm[i-1] >= '0' && srpm[i-1] <= '9' {
			return srpm[:i]
		}
	}
	return srpm
}

func vulnRunTool(ctx context.Context, name string, args ...string) ([]string, error) {
	runCtx, cancel := context.WithTimeout(ctx, vulnExecTimeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, name, args...)
	var stdout bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &stdout, max: vulnMaxOutputSize}
	var stderr bytes.Buffer
	cmd.Stderr = &limitedWriter{w: &stderr, max: 4 << 10}
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	text := stdout.String()
	return strings.Split(strings.TrimRight(text, "\n"), "\n"), nil
}

// CollectVulnInventory lê a distribuição e lista os pacotes instalados (somente leitura).
func CollectVulnInventory(ctx context.Context) config.VulnInventory {
	inv := config.VulnInventory{CollectedAt: time.Now().UTC().Format(time.RFC3339)}
	release, err := os.ReadFile("/etc/os-release")
	if err != nil {
		inv.Error = "/etc/os-release indisponível"
		return inv
	}
	distro := parseOSRelease(string(release))
	inv.Distro, inv.Release = distro.ID, vulnField(distro.VersionID)
	ids := distro.ID + " " + distro.IDLike
	var lines []string
	var truncated bool
	run := func(name string, args ...string) bool {
		out, err := vulnRunTool(ctx, name, args...)
		if err != nil {
			return false
		}
		lines = out
		return true
	}
	switch {
	case strings.Contains(ids, "ubuntu"), strings.Contains(ids, "debian"):
		if !run("dpkg-query", "-W", "-f=${Package}\t${Version}\t${Source}\t${source:Version}\n") {
			inv.Error = "dpkg-query indisponível"
			return inv
		}
		inv.Packages, truncated = parseDpkgLines(lines, vulnMaxPackages)
		if distro.ID == "" {
			inv.Distro = "debian"
		}
	case strings.Contains(ids, "alpine"):
		if !run("apk", "info", "-v") {
			inv.Error = "apk indisponível"
			return inv
		}
		inv.Packages, truncated = parseApkLines(lines, vulnMaxPackages)
	case strings.Contains(ids, "rhel"), strings.Contains(ids, "fedora"), strings.Contains(ids, "centos"),
		strings.Contains(ids, "rocky"), strings.Contains(ids, "alma"), strings.Contains(ids, "ol"):
		if !run("rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{SOURCERPM}\t%{EPOCH}\n") {
			inv.Error = "rpm indisponível"
			return inv
		}
		// SOURCERPM é "openssl-3.0.7-20.el9.src.rpm": extrai o nome de origem.
		for i, line := range lines {
			parts := strings.Split(line, "\t")
			if len(parts) > 2 {
				parts[2] = rpmSourceName(parts[2])
				lines[i] = strings.Join(parts, "\t")
			}
		}
		inv.Packages, truncated = parseRpmLines(lines, vulnMaxPackages)
	default:
		inv.Error = "distribuição sem base de vulnerabilidades configurada"
		return inv
	}
	inv.Truncated = truncated
	if len(inv.Packages) == 0 && inv.Error == "" {
		inv.Error = "nenhum pacote listado"
	}
	return inv
}
