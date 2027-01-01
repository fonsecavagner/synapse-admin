// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"

	"synapse-agent/internal/config"
)

// currentSCAPlatform retorna uma identidade conservadora da plataforma. Não usa
// ID_LIKE por substring: aceita apenas tokens completos e uma distro identificada.
func currentSCAPlatform() string {
	switch runtime.GOOS {
	case "linux":
		content, err := os.ReadFile("/etc/os-release")
		if err != nil {
			return "linux:unknown"
		}
		return linuxSCAPlatform(string(content))
	case "windows":
		return windowsSCAPlatform()
	default:
		return runtime.GOOS + ":unknown"
	}
}

// SCAPlatform identifica a plataforma local usada para decidir aplicabilidade.
func SCAPlatform() string { return currentSCAPlatform() }

func linuxSCAPlatform(content string) string {
	distro := parseOSRelease(content)
	id := strings.ToLower(strings.TrimSpace(distro.ID))
	version := strings.TrimSpace(distro.VersionID)
	if id == "" || version == "" {
		return "linux:unknown"
	}
	fields := strings.Fields(strings.ToLower(distro.IDLike))
	like := make(map[string]bool, len(fields))
	for _, token := range fields {
		like[token] = true
	}
	major := version
	if dot := strings.IndexByte(major, '.'); dot >= 0 {
		major = major[:dot]
	}
	switch id {
	case "debian":
		if n, err := strconv.Atoi(major); err == nil && n > 0 {
			return "linux:debian:" + major
		}
	case "ubuntu":
		parts := strings.Split(version, ".")
		if len(parts) >= 2 {
			return "linux:ubuntu:" + parts[0] + "." + parts[1]
		}
	case "rhel", "redhat", "rocky", "rocky-linux", "almalinux", "alma", "ol", "oracle", "centos", "centos_stream", "centos-stream", "scientific":
		if n, err := strconv.Atoi(major); err == nil && n > 0 {
			return "linux:rhel:" + major
		}
	default:
		// Derivado adicional: ID_LIKE só confirma quando há ID concreto e um
		// token completo rhel/centos, não uma substring ambígua.
		if like["rhel"] || like["centos"] {
			if n, err := strconv.Atoi(major); err == nil && n > 0 {
				return "linux:rhel:" + major
			}
		}
	}
	return "linux:unknown"
}

func windowsSCAPlatform() string {
	const key = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	product := windowsRegistryValue(key, "ProductName")
	display := strings.ToLower(windowsRegistryValue(key, "DisplayVersion"))
	buildText := windowsRegistryValue(key, "CurrentBuildNumber")
	build, _ := strconv.Atoi(buildText)
	productLower := strings.ToLower(product)
	if product == "" || build == 0 {
		return "windows:unknown"
	}
	if strings.Contains(productLower, "server") {
		for _, year := range []string{"2025", "2022", "2019", "2016"} {
			if strings.Contains(productLower, year) {
				return "windows:server:" + year
			}
		}
		return "windows:unknown"
	}
	if build >= 22000 {
		if display == "" {
			return "windows:unknown"
		}
		return "windows:11:" + strings.ReplaceAll(display, " ", "")
	}
	if build >= 10240 && strings.Contains(productLower, "windows 10") {
		return "windows:10"
	}
	return "windows:unknown"
}

func windowsRegistryValue(key, value string) string {
	out, err := exec.Command("reg.exe", "query", key, "/v", value).Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && strings.EqualFold(fields[0], value) {
			return strings.TrimSpace(strings.Join(fields[2:], " "))
		}
	}
	return ""
}

func scaPlatformMatches(required, actual string) bool {
	return required != "" && required != "unsupported" && actual != "" && required == actual
}

func filterSCARulesForPlatform(policy config.SCAPolicy, actual string) ([]config.SCARule, []string, bool) {
	actualOS := strings.SplitN(actual, ":", 2)[0]
	skipped := map[string]bool{}
	if policy.OS != "" && !strings.EqualFold(policy.OS, actualOS) {
		for _, name := range policy.Profiles {
			if name != "" {
				skipped[name] = true
			}
		}
		return nil, sortedProfileNames(skipped), len(policy.Rules) > 0
	}
	applicable := make([]config.SCARule, 0, len(policy.Rules))
	for _, rule := range policy.Rules {
		matches := len(rule.Platforms) == 0
		for _, required := range rule.Platforms {
			if scaPlatformMatches(required, actual) {
				matches = true
				break
			}
		}
		if matches {
			applicable = append(applicable, rule)
		} else if rule.Profile != "" {
			skipped[rule.Profile] = true
		}
	}
	return applicable, sortedProfileNames(skipped), len(applicable) == 0 && len(policy.Rules) > 0
}

func sortedProfileNames(names map[string]bool) []string {
	out := make([]string, 0, len(names))
	for name := range names {
		out = append(out, name)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
