// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const platformCheckOutputLimit = 256 * 1024

var errPlatformOutputTooLarge = errors.New("platform check output exceeded limit")

type cappedOutput struct {
	data     []byte
	overflow bool
}

type platformReadCommandSpec struct {
	executable string
	args       []string
}

// These commands are fixed, local, and read-only. Do not add commands that mutate
// runtime state, execute inside guests/containers, or expose arbitrary host input.
var platformReadCommands = map[string]platformReadCommandSpec{
	"podman_containers": {executable: "podman", args: []string{"ps", "--all", "--format", "json"}},
	"podman_stats":      {executable: "podman", args: []string{"stats", "--no-stream", "--format", "json"}},
	"libvirt_domains":   {executable: "virsh", args: []string{"--readonly", "-c", "qemu:///system", "domstats", "--all", "--state", "--cpu-total", "--balloon", "--block", "--interface"}},
	"lxc_containers":    {executable: "lxc-ls", args: []string{"--defined", "-1"}},
	"lxc_running":       {executable: "lxc-ls", args: []string{"--running", "-1"}},
	"proxmox_cluster":   {executable: "pvesh", args: []string{"get", "/cluster/status", "--output-format", "json"}},
	"proxmox_guests":    {executable: "pvesh", args: []string{"get", "/cluster/resources", "--type", "vm", "--output-format", "json"}},
}

func (b *cappedOutput) Write(p []byte) (int, error) {
	remaining := platformCheckOutputLimit - len(b.data)
	if remaining <= 0 {
		b.overflow = true
		return len(p), nil
	}
	if len(p) > remaining {
		b.data = append(b.data, p[:remaining]...)
		b.overflow = true
		return len(p), nil
	}
	b.data = append(b.data, p...)
	return len(p), nil
}

// runPlatformReadCommand accepts only a command ID from platformReadCommands;
// it never invokes a shell, inherits stdin, captures stderr, or accepts host input.
func runPlatformReadCommand(ctx context.Context, commandID string) (string, bool, error) {
	spec, ok := platformReadCommands[commandID]
	if !ok {
		return "", false, errors.New("platform check command is not allowlisted")
	}
	path, err := exec.LookPath(spec.executable)
	if err != nil {
		return "", false, nil
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	args := append([]string(nil), spec.args...)
	cmd := exec.CommandContext(cctx, path, args...)
	cmd.Stdin = nil
	cmd.Stderr = io.Discard
	var out cappedOutput
	cmd.Stdout = &out
	err = cmd.Run()
	if out.overflow {
		return "", true, errPlatformOutputTooLarge
	}
	if err != nil {
		return "", true, err
	}
	return string(out.data), true, nil
}

type podmanContainerSummary struct {
	State  string `json:"State"`
	Status string `json:"Status"`
	Health string `json:"Health"`
}

func parsePodmanContainersJSON(raw string) (running, stopped, unhealthy int, err error) {
	var containers []podmanContainerSummary
	if err = json.Unmarshal([]byte(raw), &containers); err != nil {
		return 0, 0, 0, err
	}
	for _, c := range containers {
		state := strings.ToLower(strings.TrimSpace(c.State))
		detail := strings.ToLower(strings.TrimSpace(c.Status))
		health := strings.ToLower(strings.TrimSpace(c.Health))
		if state == "running" || strings.HasPrefix(detail, "up ") {
			running++
		} else if state != "" {
			stopped++
		}
		if health == "unhealthy" || strings.Contains(detail, "unhealthy") {
			unhealthy++
		}
	}
	return running, stopped, unhealthy, nil
}

func parsePodmanStatsJSON(raw string) (containers int, maxCPUPercent, maxMemoryPercent float64, err error) {
	decoder := json.NewDecoder(strings.NewReader(raw))
	var rows []map[string]any
	if err = decoder.Decode(&rows); err != nil {
		// Podman versions can also emit one JSON object per line.
		rows = nil
		decoder = json.NewDecoder(strings.NewReader(raw))
		for {
			var row map[string]any
			if decodeErr := decoder.Decode(&row); decodeErr != nil {
				if decodeErr == io.EOF {
					break
				}
				return 0, 0, 0, decodeErr
			}
			rows = append(rows, row)
		}
	}
	readPercent := func(row map[string]any, keys ...string) (float64, bool) {
		for key, value := range row {
			for _, candidate := range keys {
				if strings.EqualFold(key, candidate) {
					text := strings.TrimSuffix(strings.TrimSpace(strings.Trim(fmt.Sprint(value), `\"`)), "%")
					n, parseErr := strconv.ParseFloat(text, 64)
					return n, parseErr == nil && !math.IsNaN(n) && !math.IsInf(n, 0) && n >= 0
				}
			}
		}
		return 0, false
	}
	for _, row := range rows {
		cpu, cpuOK := readPercent(row, "CPUPerc", "CPU %", "cpu_percent", "cpu_pct")
		memory, memoryOK := readPercent(row, "MemPerc", "Mem %", "mem_percent", "memory_percent")
		if !cpuOK || !memoryOK || memory > 100 {
			return 0, 0, 0, fmt.Errorf("podman stats row is missing valid CPU/memory percentages")
		}
		containers++
		if cpu > maxCPUPercent {
			maxCPUPercent = cpu
		}
		if memory > maxMemoryPercent {
			maxMemoryPercent = memory
		}
	}
	return containers, round2(maxCPUPercent), round2(maxMemoryPercent), nil
}

func parseNamedInventory(raw string) int {
	count := 0
	for _, line := range strings.Split(raw, "\n") {
		if strings.TrimSpace(line) != "" {
			count++
		}
	}
	return count
}

type proxmoxClusterEntry struct {
	Type    string `json:"type"`
	Online  int    `json:"online"`
	Quorate int    `json:"quorate"`
}

type proxmoxResource struct {
	Type   string  `json:"type"`
	Status string  `json:"status"`
	CPU    float64 `json:"cpu"`
	MaxCPU float64 `json:"maxcpu"`
	Mem    float64 `json:"mem"`
	MaxMem float64 `json:"maxmem"`
}

func parseProxmoxClusterJSON(raw string) (nodes, offline int, quorate *bool, err error) {
	var entries []proxmoxClusterEntry
	if err = json.Unmarshal([]byte(raw), &entries); err != nil {
		return 0, 0, nil, err
	}
	for _, entry := range entries {
		if entry.Type == "node" {
			nodes++
			if entry.Online == 0 {
				offline++
			}
		}
		if entry.Type == "cluster" {
			value := entry.Quorate != 0
			quorate = &value
		}
	}
	return nodes, offline, quorate, nil
}

func parseProxmoxResourcesJSON(raw string) (guests, running, stopped int, cpuPct, memoryPct float64, err error) {
	var entries []proxmoxResource
	if err = json.Unmarshal([]byte(raw), &entries); err != nil {
		return 0, 0, 0, 0, 0, err
	}
	var cpuUsed, cpuCapacity, memoryUsed, memoryCapacity float64
	for _, item := range entries {
		if item.Type != "qemu" && item.Type != "lxc" {
			continue
		}
		guests++
		if strings.EqualFold(item.Status, "running") {
			running++
		} else {
			stopped++
		}
		if item.MaxCPU > 0 {
			cpuUsed += item.CPU
			cpuCapacity += item.MaxCPU
		}
		if item.MaxMem > 0 {
			memoryUsed += item.Mem
			memoryCapacity += item.MaxMem
		}
	}
	if cpuCapacity > 0 {
		cpuPct = round2(cpuUsed / cpuCapacity * 100)
	}
	if memoryCapacity > 0 {
		memoryPct = round2(memoryUsed / memoryCapacity * 100)
	}
	return
}

func parseLibvirtDomainStats(raw string) (domains, running, paused int, cpuTimeNS, memoryRSSKiB uint64) {
	inDomain := false
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "Domain:") {
			domains++
			inDomain = true
			continue
		}
		if !inDomain {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
		if err != nil {
			continue
		}
		switch strings.TrimSpace(key) {
		case "state.state":
			if n == 1 {
				running++
			} else if n == 3 {
				paused++
			}
		case "cpu.time":
			cpuTimeNS += n
		case "balloon.rss":
			memoryRSSKiB += n
		}
	}
	return
}

func unavailablePlatformCheck(name, summary string) PluginResult {
	return PluginResult{Name: name, Status: "UNKNOWN", Summary: summary, Source: "builtin_synapse"}
}

func checkPodmanContainers(ctx context.Context) *PluginResult {
	const name = "Synapse: Podman Containers"
	raw, available, err := runPlatformReadCommand(ctx, "podman_containers")
	if !available {
		return nil
	}
	if err != nil {
		result := unavailablePlatformCheck(name, "Consulta local read-only do Podman indisponível (permissão, timeout ou saída inválida).")
		return &result
	}
	running, stopped, unhealthy, err := parsePodmanContainersJSON(raw)
	if err != nil {
		result := unavailablePlatformCheck(name, "Resposta JSON do Podman inválida ou incompatível.")
		return &result
	}
	status := "OK"
	if unhealthy > 0 {
		status = "CRIT"
	}
	return &PluginResult{
		Name: name, Status: status,
		Summary: "Rodando: " + strconv.Itoa(running) + " · Parados: " + strconv.Itoa(stopped) + " · Unhealthy: " + strconv.Itoa(unhealthy),
		Source:  "builtin_synapse",
		Metrics: []PluginMetric{
			{Name: "podman_running", Value: float64(running)},
			{Name: "podman_stopped", Value: float64(stopped)},
			{Name: "podman_unhealthy", Value: float64(unhealthy)},
		},
	}
}

func checkLibvirtDomains(ctx context.Context) *PluginResult {
	// On a Proxmox node, pvesh is the authoritative guest inventory. Avoid
	// publishing the same QEMU guests again through the local libvirt driver.
	if _, err := exec.LookPath("pvesh"); err == nil {
		return nil
	}
	const name = "Synapse: Libvirt KVM Domains"
	raw, available, err := runPlatformReadCommand(ctx, "libvirt_domains")
	if !available {
		return nil
	}
	if err != nil {
		result := unavailablePlatformCheck(name, "Inventário libvirt read-only indisponível; verifique serviço, URI qemu:///system e ACL de leitura.")
		return &result
	}
	domains, running, paused, cpuTimeNS, memoryRSSKiB := parseLibvirtDomainStats(raw)
	status := "OK"
	if paused > 0 {
		status = "WARN"
	}
	return &PluginResult{
		Name: name, Status: status,
		Summary: "Domínios: " + strconv.Itoa(domains) + " · Ativos: " + strconv.Itoa(running) + " · Pausados: " + strconv.Itoa(paused),
		Source:  "builtin_synapse", Metrics: []PluginMetric{
			{Name: "libvirt_domains_visible", Value: float64(domains)},
			{Name: "libvirt_domains_running", Value: float64(running)},
			{Name: "libvirt_domains_paused", Value: float64(paused)},
			{Name: "libvirt_cpu_time_ns_total", Value: float64(cpuTimeNS), Unit: "ns"},
			{Name: "libvirt_guest_rss_kib_total", Value: float64(memoryRSSKiB), Unit: "KiB"},
		},
	}
}

func checkPodmanResourceMetrics(ctx context.Context) *PluginResult {
	raw, available, err := runPlatformReadCommand(ctx, "podman_stats")
	if !available {
		return nil
	}
	if err != nil {
		result := unavailablePlatformCheck("Synapse: Podman Resource Metrics", "Stats agregadas do Podman indisponíveis; inventário de containers é reportado separadamente.")
		return &result
	}
	count, maxCPU, maxMemory, err := parsePodmanStatsJSON(raw)
	if err != nil {
		result := unavailablePlatformCheck("Synapse: Podman Resource Metrics", "Resposta de stats do Podman inválida; dados brutos foram descartados.")
		return &result
	}
	warn, crit := 80.0, 95.0
	status := "OK"
	if maxMemory >= crit {
		status = "CRIT"
	} else if maxMemory >= warn {
		status = "WARN"
	}
	return &PluginResult{Name: "Synapse: Podman Resource Metrics", Status: status,
		Summary: "Com stats: " + strconv.Itoa(count) + " · Maior CPU: " + strconv.FormatFloat(maxCPU, 'f', 1, 64) + "% · Maior memória: " + strconv.FormatFloat(maxMemory, 'f', 1, 64) + "%",
		Source:  "builtin_synapse", Metrics: []PluginMetric{{Name: "podman_stats_containers", Value: float64(count)},
			{Name: "podman_container_cpu_max_percent", Value: maxCPU, Unit: "%"},
			{Name: "podman_container_memory_max_percent", Value: maxMemory, Unit: "%", Warn: &warn, Crit: &crit}}}
}

func checkLXCContainers(ctx context.Context) *PluginResult {
	const name = "Synapse: LXC Containers"
	raw, available, err := runPlatformReadCommand(ctx, "lxc_containers")
	if !available {
		return nil
	}
	if err != nil {
		result := unavailablePlatformCheck(name, "Inventário local LXC indisponível; verifique lxcpath e permissões sem elevar privilégios automaticamente.")
		return &result
	}
	runningRaw, runningAvailable, runningErr := runPlatformReadCommand(ctx, "lxc_running")
	if !runningAvailable || runningErr != nil {
		result := unavailablePlatformCheck(name, "A lista de containers ativos do LXC não pôde ser consultada; estado parcial não será tratado como OK.")
		return &result
	}
	defined, running := parseNamedInventory(raw), parseNamedInventory(runningRaw)
	if running > defined {
		result := unavailablePlatformCheck(name, "Inventários LXC inconsistentes entre consultas; coleta será repetida no próximo ciclo.")
		return &result
	}
	return &PluginResult{
		Name: name, Status: "OK", Summary: "Definidos: " + strconv.Itoa(defined) + " · Ativos: " + strconv.Itoa(running) + " · Parados: " + strconv.Itoa(defined-running),
		Source: "builtin_synapse", Metrics: []PluginMetric{
			{Name: "lxc_containers_defined", Value: float64(defined)},
			{Name: "lxc_containers_running", Value: float64(running)},
			{Name: "lxc_containers_stopped", Value: float64(defined - running)},
		},
	}
}

func checkProxmoxCluster(ctx context.Context) []PluginResult {
	clusterRaw, available, err := runPlatformReadCommand(ctx, "proxmox_cluster")
	if !available {
		return nil
	}
	const clusterName = "Synapse: Proxmox VE Cluster"
	if err != nil {
		return []PluginResult{unavailablePlatformCheck(clusterName, "API local pvesh de somente leitura indisponível; verifique ACL mínima e serviço Proxmox.")}
	}
	nodes, offline, quorate, err := parseProxmoxClusterJSON(clusterRaw)
	if err != nil {
		return []PluginResult{unavailablePlatformCheck(clusterName, "Resposta de cluster Proxmox inválida ou incompatível com a versão.")}
	}
	if nodes == 0 {
		return []PluginResult{unavailablePlatformCheck(clusterName, "Resposta Proxmox válida sem nós: inventário vazio não será considerado saudável.")}
	}
	status := "OK"
	if offline > 0 || (quorate != nil && !*quorate) {
		status = "CRIT"
	}
	cluster := PluginResult{Name: clusterName, Status: status,
		Summary: "Nós: " + strconv.Itoa(nodes) + " · Offline: " + strconv.Itoa(offline), Source: "builtin_synapse",
		Metrics: []PluginMetric{{Name: "proxmox_nodes", Value: float64(nodes)}, {Name: "proxmox_nodes_offline", Value: float64(offline)}}}
	if quorate != nil {
		value := 0.0
		if *quorate {
			value = 1
		}
		cluster.Metrics = append(cluster.Metrics, PluginMetric{Name: "proxmox_cluster_quorate", Value: value})
	}
	guestsRaw, _, guestsErr := runPlatformReadCommand(ctx, "proxmox_guests")
	if guestsErr != nil {
		return []PluginResult{cluster, unavailablePlatformCheck("Synapse: Proxmox VE Guests", "Inventário de guests indisponível; estado do cluster permanece separado.")}
	}
	guests, running, stopped, cpuPct, memoryPct, parseErr := parseProxmoxResourcesJSON(guestsRaw)
	if parseErr != nil {
		return []PluginResult{cluster, unavailablePlatformCheck("Synapse: Proxmox VE Guests", "Resposta de recursos Proxmox inválida ou incompatível com a versão.")}
	}
	warn, crit := 80.0, 95.0
	guestStatus := cluster.Status
	if cpuPct >= crit || memoryPct >= crit {
		guestStatus = "CRIT"
	} else if guestStatus == "OK" && (cpuPct >= warn || memoryPct >= warn) {
		guestStatus = "WARN"
	}
	guestResult := PluginResult{Name: "Synapse: Proxmox VE Guests", Status: guestStatus,
		Summary: "Guests: " + strconv.Itoa(guests) + " · Ativos: " + strconv.Itoa(running) + " · Parados: " + strconv.Itoa(stopped), Source: "builtin_synapse",
		Metrics: []PluginMetric{
			{Name: "proxmox_guests_total", Value: float64(guests)}, {Name: "proxmox_guests_running", Value: float64(running)}, {Name: "proxmox_guests_stopped", Value: float64(stopped)},
			{Name: "proxmox_guest_cpu_capacity_percent", Value: cpuPct, Unit: "%", Warn: &warn, Crit: &crit},
			{Name: "proxmox_guest_memory_capacity_percent", Value: memoryPct, Unit: "%", Warn: &warn, Crit: &crit},
		}}
	return []PluginResult{cluster, guestResult}
}

func collectLinuxPlatformChecks(ctx context.Context) []PluginResult {
	checks := []*PluginResult{
		checkPodmanContainers(ctx),
		checkPodmanResourceMetrics(ctx),
		checkLibvirtDomains(ctx),
		checkLXCContainers(ctx),
	}
	results := make([]PluginResult, 0, len(checks))
	for _, check := range checks {
		if check != nil {
			results = append(results, *check)
		}
	}
	results = append(results, checkProxmoxCluster(ctx)...)
	return results
}
