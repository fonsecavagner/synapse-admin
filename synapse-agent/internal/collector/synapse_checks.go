// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/disk"
)

var (
	synapseBuiltinMu         sync.Mutex
	synapseSlowCacheAt       time.Time
	synapseSlowCachedResults []PluginResult
	synapseSlowCacheInterval = 5 * time.Minute
)

// CollectSynapseBuiltinChecks executes lightweight, zero-RCE native Synapse checks
// (NTP sync, Docker containers, OS pending updates/reboot, security log error checks,
// and Linux filesystem inodes & read-only mounts).
func CollectSynapseBuiltinChecks(ctx context.Context) []PluginResult {
	results := make([]PluginResult, 0, 6)

	// 1. Fast check: Linux inodes & read-only mounts
	if runtime.GOOS == "linux" {
		if res := checkLinuxMountsAndInodes(ctx); res != nil {
			results = append(results, *res)
		}
	}

	// 2. Fast check: NTP / Clock sync (chrony / systemd-timesyncd / Windows w32tm)
	if res := checkNTPSync(ctx); res != nil {
		results = append(results, *res)
	}

	// 3. Cached every 5 min: Docker, platform-local checks, OS Updates/Reboot, and Security Logs
	synapseBuiltinMu.Lock()
	useCache := !synapseSlowCacheAt.IsZero() && time.Since(synapseSlowCacheAt) < synapseSlowCacheInterval
	cached := append([]PluginResult(nil), synapseSlowCachedResults...)
	synapseBuiltinMu.Unlock()

	var slow []PluginResult
	if useCache {
		slow = cached
	} else {
		slow = make([]PluginResult, 0, 8)
		slow = append(slow, checkDockerContainers(ctx)...)
		if runtime.GOOS == "linux" {
			slow = append(slow, collectLinuxPlatformChecks(ctx)...)
		}
		if res := checkOSUpdatesAndReboot(ctx); res != nil {
			slow = append(slow, *res)
		}
		if res := checkSecurityLogs(ctx); res != nil {
			slow = append(slow, *res)
		}

		synapseBuiltinMu.Lock()
		synapseSlowCacheAt = time.Now()
		synapseSlowCachedResults = append([]PluginResult(nil), slow...)
		synapseBuiltinMu.Unlock()
	}

	results = append(results, slow...)

	// 4. Embedded platform-specific (Linux / BSD / Windows) + multiplatform checks
	seen := make(map[string]struct{}, len(results)+16)
	for _, r := range results {
		seen[strings.ToLower(strings.TrimSpace(r.Name))] = struct{}{}
	}
	for _, r := range CollectEmbeddedPlatformChecks(ctx) {
		k := strings.ToLower(strings.TrimSpace(r.Name))
		if k == "" {
			continue
		}
		if _, exists := seen[k]; exists {
			continue
		}
		seen[k] = struct{}{}
		results = append(results, r)
	}
	hash, available := linuxFirewallFingerprint(ctx)
	augmentSynapsePlatformResults(results, hash, available)
	return results
}

func checkLinuxMountsAndInodes(ctx context.Context) *PluginResult {
	parts, err := disk.PartitionsWithContext(ctx, false)
	if err != nil || len(parts) == 0 {
		return nil
	}
	maxInode := 0.0
	maxMount := "/"
	roMounts := make([]string, 0)
	for _, p := range parts {
		if strings.HasPrefix(p.Mountpoint, "/snap/") || strings.HasPrefix(p.Mountpoint, "/boot") {
			continue
		}
		for _, opt := range p.Opts {
			if opt == "ro" && !strings.Contains(p.Fstype, "squashfs") && !strings.Contains(p.Fstype, "iso9660") {
				roMounts = append(roMounts, p.Mountpoint)
				break
			}
		}
		if u, uerr := disk.UsageWithContext(ctx, p.Mountpoint); uerr == nil && u != nil && u.InodesTotal > 0 {
			if u.InodesUsedPercent > maxInode {
				maxInode = round2(u.InodesUsedPercent)
				maxMount = p.Mountpoint
			}
		}
	}
	warnVal, critVal := 80.0, 95.0
	status := "OK"
	summary := fmt.Sprintf("Maior uso de inodes: %.1f%% (%s)", maxInode, maxMount)
	if len(roMounts) > 0 {
		status = "CRIT"
		summary = fmt.Sprintf("Filesystem somente leitura detectado: %s · Inodes máx %.1f%%", strings.Join(roMounts, ", "), maxInode)
	} else if maxInode >= critVal {
		status = "CRIT"
	} else if maxInode >= warnVal {
		status = "WARN"
	}
	return &PluginResult{
		Name:    "Synapse: Filesystem Inodes & Mounts",
		Status:  status,
		Summary: summary,
		Source:  "builtin_synapse",
		Metrics: []PluginMetric{
			{Name: "max_inode_percent", Value: maxInode, Unit: "%", Warn: &warnVal, Crit: &critVal},
			{Name: "ro_mounts_count", Value: float64(len(roMounts)), Unit: ""},
		},
	}
}

func checkNTPSync(ctx context.Context) *PluginResult {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	if runtime.GOOS == "linux" {
		if path, err := exec.LookPath("chronyc"); err == nil {
			if out, err := exec.CommandContext(cctx, path, "tracking").Output(); err == nil {
				offsetMs := 0.0
				synced := true
				for _, line := range strings.Split(string(out), "\n") {
					low := strings.ToLower(strings.TrimSpace(line))
					if strings.HasPrefix(low, "system time") {
						fields := strings.Fields(line)
						for i, f := range fields {
							if v, verr := strconv.ParseFloat(f, 64); verr == nil && i > 1 {
								offsetMs = round2(v * 1000.0)
								break
							}
						}
					}
					if strings.Contains(low, "leap status") && strings.Contains(low, "not synchronised") {
						synced = false
					}
				}
				w, c := 100.0, 500.0
				st := "OK"
				if !synced || offsetMs >= c {
					st = "CRIT"
				} else if offsetMs >= w {
					st = "WARN"
				}
				return &PluginResult{
					Name:    "Synapse: NTP / Clock Sync",
					Status:  st,
					Summary: fmt.Sprintf("Chrony sincronizado=%v · Offset %.2f ms", synced, offsetMs),
					Source:  "builtin_synapse",
					Metrics: []PluginMetric{
						{Name: "ntp_offset_ms", Value: offsetMs, Unit: "ms", Warn: &w, Crit: &c},
					},
				}
			}
		}
		if path, err := exec.LookPath("timedatectl"); err == nil {
			if out, err := exec.CommandContext(cctx, path, "show", "-p", "NTPSynchronized", "--value").Output(); err == nil {
				synced := strings.EqualFold(strings.TrimSpace(string(out)), "yes")
				st := "OK"
				val := 1.0
				msg := "Relógio sincronizado via NTP (systemd-timesyncd)"
				if !synced {
					st = "WARN"
					val = 0.0
					msg = "Relógio não sincronizado via NTP"
				}
				return &PluginResult{
					Name:    "Synapse: NTP / Clock Sync",
					Status:  st,
					Summary: msg,
					Source:  "builtin_synapse",
					Metrics: []PluginMetric{{Name: "ntp_synced", Value: val, Unit: ""}},
				}
			}
		}
	} else if runtime.GOOS == "windows" {
		if out, err := exec.CommandContext(cctx, "w32tm", "/query", "/status").Output(); err == nil {
			txt := string(out)
			synced := !strings.Contains(strings.ToLower(txt), "local cmos clock")
			st := "OK"
			val := 1.0
			msg := "W32Time sincronizado"
			if !synced {
				st = "WARN"
				val = 0.0
				msg = "W32Time usando relógio local CMOS"
			}
			return &PluginResult{
				Name:    "Synapse: NTP / Clock Sync",
				Status:  st,
				Summary: msg,
				Source:  "builtin_synapse",
				Metrics: []PluginMetric{{Name: "ntp_synced", Value: val, Unit: ""}},
			}
		}
	}
	return nil
}

func parseDockerContainerStatusOutput(output string) (running, stopped, unhealthy int) {
	rows, _, _ := parseDockerContainerDetails(output)
	for _, row := range rows {
		if row.state == "running" {
			running++
		} else {
			stopped++
		}
		if row.unhealthy {
			unhealthy++
		}
	}
	return
}

type dockerContainerDetail struct {
	name, state           string
	unhealthy, restarting bool
	restarts              int
}

func parseDockerContainerDetails(output string) ([]dockerContainerDetail, map[string]string, error) {
	rows := make([]dockerContainerDetail, 0)
	problems := map[string]string{}
	for _, raw := range strings.Split(strings.TrimSpace(output), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		fields := strings.Split(line, "|")
		state := strings.ToLower(strings.TrimSpace(fields[0]))
		detail := ""
		if len(fields) > 1 {
			detail = strings.ToLower(fields[1])
		}
		name := "container"
		if len(fields) > 2 {
			name = nativeSanitizeName(fields[2])
		}
		restarts := 0
		if len(fields) > 3 {
			restarts, _ = strconv.Atoi(strings.TrimSpace(fields[3]))
		}
		unhealthy := strings.Contains(detail, "unhealthy")
		restarting := state == "restarting"
		row := dockerContainerDetail{name: name, state: state, unhealthy: unhealthy, restarting: restarting, restarts: restarts}
		rows = append(rows, row)
		if unhealthy {
			problems[name] = "unhealthy"
		} else if restarting {
			problems[name] = "restarting"
		} else if restarts >= 5 {
			problems[name] = fmt.Sprintf("reiniciado %d vezes", restarts)
		}
	}
	return rows, problems, nil
}

type dockerStatsRow struct {
	CPU    string `json:"CPUPerc"`
	Memory string `json:"MemPerc"`
}

func parseDockerStatsOutput(output string) (containers int, maxCPUPercent, maxMemoryPercent float64, err error) {
	for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var row dockerStatsRow
		if err = json.Unmarshal([]byte(line), &row); err != nil {
			return 0, 0, 0, err
		}
		cpu, cpuErr := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(row.CPU), "%"), 64)
		memory, memoryErr := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(row.Memory), "%"), 64)
		if cpuErr != nil || memoryErr != nil || math.IsNaN(cpu) || math.IsInf(cpu, 0) || cpu < 0 || math.IsNaN(memory) || math.IsInf(memory, 0) || memory < 0 || memory > 100 {
			return 0, 0, 0, fmt.Errorf("docker stats row contains invalid percentage fields")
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

func runDockerReadCommand(ctx context.Context, path string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, path, args...)
	cmd.Stdin = nil
	cmd.Stderr = io.Discard
	var out cappedOutput
	cmd.Stdout = &out
	err := cmd.Run()
	if out.overflow {
		return "", errPlatformOutputTooLarge
	}
	if err != nil {
		return "", err
	}
	return string(out.data), nil
}

func checkDockerContainers(ctx context.Context) []PluginResult {
	path, err := exec.LookPath("docker")
	if err != nil {
		return nil
	}
	out, err := runDockerReadCommand(ctx, path, "ps", "-a", "--format", "{{.State}}|{{.Status}}|{{.Names}}|{{.RestartCount}}")
	if err != nil {
		return []PluginResult{unavailablePlatformCheck("Synapse: Docker Containers", "Daemon Docker ou listagem read-only indisponível (permissão, timeout ou erro do serviço).")}
	}
	rows, problems, _ := parseDockerContainerDetails(out)
	running, stopped, unhealthy := parseDockerContainerStatusOutput(out)
	status := "OK"
	if unhealthy > 0 {
		status = "CRIT"
	} else if len(problems) > 0 {
		status = "WARN"
	}
	details := make([]string, 0)
	metrics := []PluginMetric{{Name: "docker_running", Value: float64(running)}, {Name: "docker_stopped", Value: float64(stopped)}, {Name: "docker_unhealthy", Value: float64(unhealthy)}}
	for i, row := range rows {
		problem := problems[row.name]
		if problem != "" {
			details = append(details, row.name+": "+problem)
		}
		suffix := fmt.Sprintf("container_%d", i+1)
		bad := 0.0
		if problem != "" {
			bad = 1
		}
		metrics = append(metrics, PluginMetric{Name: "docker_" + suffix + "_restart_count", Value: float64(row.restarts)}, PluginMetric{Name: "docker_" + suffix + "_problem", Value: bad})
	}
	summary := fmt.Sprintf("Rodando: %d · Parados: %d · Unhealthy: %d", running, stopped, unhealthy)
	if len(rows) == 0 {
		summary = "Nenhum container encontrado"
	}
	if len(details) > 0 {
		summary += " · " + strings.Join(details, " · ")
	}
	containerResult := PluginResult{
		Name: "Synapse: Docker Containers", Status: status,
		Summary: summary, Source: "builtin_synapse", Metrics: metrics,
	}
	statsOut, statsErr := runDockerReadCommand(ctx, path, "stats", "--no-stream", "--format", "{{json .}}")
	if statsErr != nil {
		return []PluginResult{containerResult, unavailablePlatformCheck("Synapse: Docker Resource Metrics", "Estatísticas agregadas do Docker indisponíveis; contagem de containers foi coletada separadamente.")}
	}
	statsContainers, maxCPU, maxMemory, parseErr := parseDockerStatsOutput(statsOut)
	if parseErr != nil {
		return []PluginResult{containerResult, unavailablePlatformCheck("Synapse: Docker Resource Metrics", "Resposta de docker stats inválida; dados brutos foram descartados.")}
	}
	warn, crit := 80.0, 95.0
	resourceStatus := "OK"
	if maxMemory >= crit {
		resourceStatus = "CRIT"
	} else if maxMemory >= warn {
		resourceStatus = "WARN"
	}
	statsResult := PluginResult{Name: "Synapse: Docker Resource Metrics", Status: resourceStatus,
		Summary: fmt.Sprintf("Com estatísticas: %d · Maior CPU: %.1f%% · Maior memória: %.1f%%", statsContainers, maxCPU, maxMemory), Source: "builtin_synapse",
		Metrics: []PluginMetric{{Name: "docker_stats_containers", Value: float64(statsContainers)},
			{Name: "docker_container_cpu_max_percent", Value: maxCPU, Unit: "%"},
			{Name: "docker_container_memory_max_percent", Value: maxMemory, Unit: "%", Warn: &warn, Crit: &crit}}}
	return []PluginResult{containerResult, statsResult}
}

func parseAptUpgradableOutput(output string) (pending int, security int) {
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "Listing") || strings.HasPrefix(trimmed, "WARNING:") {
			continue
		}
		if strings.Contains(trimmed, "/") {
			pending++
			low := strings.ToLower(trimmed)
			if strings.Contains(low, "-security") || strings.Contains(low, "/security") {
				security++
			}
		}
	}
	return pending, security
}

func parseDnfCheckUpdateOutput(output string) int {
	pending := 0
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "Last metadata") || strings.HasPrefix(trimmed, "Obsoleting") || strings.HasPrefix(trimmed, "Security:") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 3 && strings.Contains(fields[0], ".") {
			pending++
		}
	}
	return pending
}

func checkOSUpdatesAndReboot(ctx context.Context) *PluginResult {
	if runtime.GOOS == "linux" {
		rebootReq := 0.0
		if _, err := os.Stat("/var/run/reboot-required"); err == nil {
			rebootReq = 1.0
		}
		pending, secPending := 0, 0
		pkgMgr := "sistema"

		if aptPath, err := exec.LookPath("apt"); err == nil {
			pkgMgr = "apt"
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			out, oerr := exec.CommandContext(cctx, aptPath, "list", "--upgradable").Output()
			cancel()
			if oerr == nil {
				pending, secPending = parseAptUpgradableOutput(string(out))
			}
		} else if dnfPath, err := exec.LookPath("dnf"); err == nil {
			pkgMgr = "dnf"
			cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
			out, _ := exec.CommandContext(cctx, dnfPath, "-q", "check-update").Output()
			cancel()
			pending = parseDnfCheckUpdateOutput(string(out))
		} else if yumPath, err := exec.LookPath("yum"); err == nil {
			pkgMgr = "yum"
			cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
			out, _ := exec.CommandContext(cctx, yumPath, "-q", "check-update").Output()
			cancel()
			pending = parseDnfCheckUpdateOutput(string(out))
		} else if zypPath, err := exec.LookPath("zypper"); err == nil {
			pkgMgr = "zypper"
			cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
			out, oerr := exec.CommandContext(cctx, zypPath, "-q", "list-updates").Output()
			cancel()
			if oerr == nil {
				for _, line := range strings.Split(string(out), "\n") {
					if strings.HasPrefix(strings.TrimSpace(line), "v |") {
						pending++
					}
				}
			}
		} else if pacPath, err := exec.LookPath("pacman"); err == nil {
			pkgMgr = "pacman"
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			out, oerr := exec.CommandContext(cctx, pacPath, "-Qu").Output()
			cancel()
			if oerr == nil {
				for _, line := range strings.Split(string(out), "\n") {
					if strings.TrimSpace(line) != "" {
						pending++
					}
				}
			}
		}

		st := "OK"
		if secPending >= 10 {
			st = "CRIT"
		} else if rebootReq > 0 || secPending > 0 || pending >= 10 {
			st = "WARN"
		}
		summary := fmt.Sprintf("Atualizações pendentes (%s): %d (segurança: %d) · Reboot pendente: %s",
			pkgMgr, pending, secPending, map[bool]string{true: "Sim", false: "Não"}[rebootReq > 0])
		wUpd, cSec := 10.0, 10.0
		wSec, wReboot := 1.0, 1.0
		return &PluginResult{
			Name:    "Synapse: OS Updates & Reboot",
			Status:  st,
			Summary: summary,
			Source:  "builtin_synapse",
			Metrics: []PluginMetric{
				{Name: "updates_pending", Value: float64(pending), Unit: "", Warn: &wUpd},
				{Name: "security_updates_pending", Value: float64(secPending), Unit: "", Warn: &wSec, Crit: &cSec},
				{Name: "reboot_required", Value: rebootReq, Unit: "", Warn: &wReboot, Dir: MetricDirMax},
			},
		}
	}

	if runtime.GOOS == "windows" {
		cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		psScript := strings.Join([]string{
			`$rb = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')`,
			`$rbVal = if ($rb) { 1 } else { 0 }`,
			psUtf8Setup,
			`$pending = 0`,
			`$sec = 0`,
			`try {`,
			`  $sess = New-Object -ComObject Microsoft.Update.Session`,
			`  $res = $sess.CreateUpdateSearcher().Search("IsInstalled=0 and Type='Software' and IsHidden=0")`,
			`  $pending = $res.Updates.Count`,
			`  foreach ($u in $res.Updates) { if (($u.Categories | Where-Object { $_.Name -match 'Security|Critical' }).Count -gt 0) { $sec++ } }`,
			`} catch {}`,
			`"$pending|$sec|$rbVal"`,
		}, "; ")
		out, err := exec.CommandContext(cctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", psScript).Output()
		if err != nil {
			return nil
		}
		parts := strings.Split(strings.TrimSpace(string(out)), "|")
		pending, secPending, rebootReq := 0, 0, 0.0
		if len(parts) >= 3 {
			pending, _ = strconv.Atoi(strings.TrimSpace(parts[0]))
			secPending, _ = strconv.Atoi(strings.TrimSpace(parts[1]))
			if strings.TrimSpace(parts[2]) == "1" {
				rebootReq = 1.0
			}
		}
		st := "OK"
		if secPending >= 5 {
			st = "CRIT"
		} else if rebootReq > 0 || secPending > 0 || pending >= 5 {
			st = "WARN"
		}
		msg := fmt.Sprintf("Windows Update pendentes: %d (segurança: %d) · Reboot pendente: %s",
			pending, secPending, map[bool]string{true: "Sim", false: "Não"}[rebootReq > 0])
		wUpd, wSec, cSec := 5.0, 1.0, 5.0
		wReboot := 1.0
		return &PluginResult{
			Name:    "Synapse: OS Updates & Reboot",
			Status:  st,
			Summary: msg,
			Source:  "builtin_synapse",
			Metrics: []PluginMetric{
				{Name: "updates_pending", Value: float64(pending), Unit: "", Warn: &wUpd},
				{Name: "security_updates_pending", Value: float64(secPending), Unit: "", Warn: &wSec, Crit: &cSec},
				{Name: "reboot_required", Value: rebootReq, Unit: "", Warn: &wReboot, Dir: MetricDirMax},
			},
		}
	}

	if runtime.GOOS == "darwin" {
		if swPath, err := exec.LookPath("softwareupdate"); err == nil {
			cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			out, oerr := exec.CommandContext(cctx, swPath, "-l").CombinedOutput()
			cancel()
			if oerr == nil {
				pending := 0
				for _, line := range strings.Split(string(out), "\n") {
					t := strings.TrimSpace(line)
					if strings.HasPrefix(t, "* Label:") || strings.HasPrefix(t, "* ") {
						pending++
					}
				}
				st := "OK"
				if pending > 0 {
					st = "WARN"
				}
				wUpd := 1.0
				return &PluginResult{
					Name:    "Synapse: OS Updates & Reboot",
					Status:  st,
					Summary: fmt.Sprintf("Atualizações macOS pendentes: %d", pending),
					Source:  "builtin_synapse",
					Metrics: []PluginMetric{
						{Name: "updates_pending", Value: float64(pending), Unit: "", Warn: &wUpd},
						{Name: "reboot_required", Value: 0, Unit: ""},
					},
				}
			}
		}
	}

	return nil
}

// parseSecurityLogLines scans recent security log lines and counts auth failures, sudo errors and security incidents.
func parseSecurityLogLines(text string) (authFailures int, sudoFailures int, secErrors int) {
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		low := strings.ToLower(line)
		isSudo := strings.Contains(low, "sudo:") || strings.Contains(low, "sudo[")
		if isSudo && (strings.Contains(low, "incorrect password") ||
			strings.Contains(low, "not in sudoers") ||
			strings.Contains(low, "authentication failure") ||
			strings.Contains(low, "user not allowed")) {
			sudoFailures++
			continue
		}
		if strings.Contains(low, "failed password") ||
			strings.Contains(low, "invalid user") ||
			strings.Contains(low, "authentication failure") ||
			strings.Contains(low, "failed publickey") ||
			strings.Contains(low, "maximum authentication attempts exceeded") ||
			strings.Contains(low, "pam_unix") && strings.Contains(low, "auth could not identify") {
			authFailures++
			continue
		}
		if strings.Contains(low, "possible break-in attempt") ||
			strings.Contains(low, `apparmor="denied"`) ||
			strings.Contains(low, "avc:  denied") ||
			(strings.Contains(low, "fail2ban") && strings.Contains(low, " ban ")) ||
			strings.Contains(low, "segfault at") ||
			strings.Contains(low, "out of memory: killed process") ||
			strings.Contains(low, "audit_log_cleared") {
			secErrors++
		}
	}
	return authFailures, sudoFailures, secErrors
}

func readFileTail(path string, maxBytes int64) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		return "", false
	}
	size := st.Size()
	if size > maxBytes {
		if _, err := f.Seek(size-maxBytes, io.SeekStart); err != nil {
			return "", false
		}
	}
	buf, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return "", false
	}
	return string(buf), true
}

func checkSecurityLogs(ctx context.Context) *PluginResult {
	wAuth, cAuth := 5.0, 20.0
	wSudo, cSudo := 1.0, 5.0
	wErr, cErr := 1.0, 10.0

	if runtime.GOOS == "linux" {
		sources := make([]string, 0, 3)
		var combined strings.Builder
		usedJournal := false
		readable := false

		// Prefer journalctl for exact last-1h window across auth/security/kernel logs
		if jPath, err := exec.LookPath("journalctl"); err == nil {
			cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			out, oerr := exec.CommandContext(cctx, jPath, "--since", "1 hour ago", "-p", "0..7", "--no-pager", "-n", "400").Output()
			cancel()
			if oerr == nil {
				readable = true
				combined.Write(out)
				combined.WriteByte('\n')
				sources = append(sources, "journald(1h)")
				usedJournal = true
			}
		}

		// Also inspect standard Linux security log files when readable (if journalctl didn't cover auth)
		for _, logPath := range []string{"/var/log/auth.log", "/var/log/secure", "/var/log/fail2ban.log"} {
			if tail, ok := readFileTail(logPath, 192*1024); ok {
				readable = true
				if !usedJournal || strings.HasSuffix(logPath, "fail2ban.log") {
					combined.WriteString(tail)
					combined.WriteByte('\n')
				}
				sources = append(sources, logPath)
			}
		}

		if !readable {
			return securityLogsUnavailable(wAuth, cAuth, wSudo, cSudo, wErr, cErr)
		}
		authFail, sudoFail, secErr := parseSecurityLogLines(combined.String())
		st := "OK"
		if authFail >= int(cAuth) || sudoFail >= int(cSudo) || secErr >= int(cErr) {
			st = "CRIT"
		} else if authFail >= int(wAuth) || sudoFail >= int(wSudo) || secErr >= int(wErr) {
			st = "WARN"
		}
		summary := fmt.Sprintf("Falhas auth: %d · Sudo: %d · Erros/bloqueios segurança: %d (fontes: %s)",
			authFail, sudoFail, secErr, strings.Join(sources, ", "))
		return &PluginResult{
			Name:    "Synapse: Security Logs",
			Status:  st,
			Summary: summary,
			Source:  "builtin_synapse",
			Metrics: []PluginMetric{
				{Name: "auth_failures_1h", Value: float64(authFail), Unit: "", Warn: &wAuth, Crit: &cAuth},
				{Name: "sudo_failures_1h", Value: float64(sudoFail), Unit: "", Warn: &wSudo, Crit: &cSudo},
				{Name: "security_errors_1h", Value: float64(secErr), Unit: "", Warn: &wErr, Crit: &cErr},
			},
		}
	}

	if runtime.GOOS == "windows" {
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		// Get-WinEvent com -FilterHashtable lança erro terminante "No events were found"
		// quando não há eventos no período (o caso normal de uma máquina sem logons
		// falhos), e erro de canal inexistente quando o log do Defender não existe.
		// Sem tratar os dois casos, o check virava UNKNOWN "indisponível" toda hora.
		psScript := strings.Join([]string{
			`$since = (Get-Date).AddHours(-1)`,
			psUtf8Setup,
			`function Count-Events([hashtable]$t) { try { return (@(Get-WinEvent -FilterHashtable $t -ErrorAction Stop)).Count } catch { $x = "$($_.FullyQualifiedErrorId) $($_.Exception.Message)"; if ($x -match 'NoMatchingEventsFound|No events were found') { return 0 } if ($x -match 'ObjectNotFound|not be found|does not exist') { return -1 } throw } }`,
			`try {`,
			`  $auth = Count-Events @{LogName='Security'; Id=4625,4771; StartTime=$since}`,
			`  $lock = Count-Events @{LogName='Security'; Id=4740; StartTime=$since}`,
			`  $auditClr = Count-Events @{LogName='Security'; Id=1102; StartTime=$since}`,
			`  $def = Count-Events @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1116,1117; StartTime=$since}`,
			`  $defNote = 'ok'`,
			`  if ($def -lt 0) { $def = 0; $defNote = 'log ausente' }`,
			`  $secErr = $auditClr + $def`,
			`  "OK|$auth|$lock|$secErr|$defNote"`,
			`} catch {`,
			`  $m = "$($_.Exception.Message)"`,
			`  if ($m -match 'denied|unauthorized|negado|não autorizada|PrivilegeNotHeld') { $m = 'sem permissão para ler o Event Log Security (execute o agente como serviço, conta SYSTEM, ou em terminal elevado)' }`,
			`  $m = ($m -replace '\s+', ' ')`,
			`  if ($m.Length -gt 160) { $m = $m.Substring(0, 160) }`,
			`  "ERR|$m"`,
			`}`,
		}, "; ")
		out, err := exec.CommandContext(cctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", psScript).Output()
		if err != nil {
			return securityLogsUnavailableWithReason("PowerShell indisponível, tempo esgotado ou saída inválida", wAuth, cAuth, wSudo, cSudo, wErr, cErr)
		}
		parts := strings.Split(strings.TrimSpace(string(out)), "|")
		if len(parts) == 2 && strings.TrimSpace(parts[0]) == "ERR" {
			return securityLogsUnavailableWithReason(strings.TrimSpace(parts[1]), wAuth, cAuth, wSudo, cSudo, wErr, cErr)
		}
		if len(parts) != 5 || strings.TrimSpace(parts[0]) != "OK" {
			return securityLogsUnavailableWithReason("resposta inesperada do PowerShell", wAuth, cAuth, wSudo, cSudo, wErr, cErr)
		}
		authFail, _ := strconv.Atoi(strings.TrimSpace(parts[1]))
		lockouts, _ := strconv.Atoi(strings.TrimSpace(parts[2]))
		secErr, _ := strconv.Atoi(strings.TrimSpace(parts[3]))
		defNote := strings.TrimSpace(parts[4])
		st := "OK"
		if authFail >= int(cAuth) || lockouts >= int(cSudo) || secErr >= 1 {
			st = "CRIT"
		} else if authFail >= int(wAuth) || lockouts >= int(wSudo) {
			st = "WARN"
		}
		summary := fmt.Sprintf("Event Log Security (1h): Logons falhos %d · Contas bloqueadas %d · Alertas Defender/Auditoria %d",
			authFail, lockouts, secErr)
		if defNote != "" && defNote != "ok" {
			summary += " (Defender: " + defNote + ")"
		}
		return &PluginResult{
			Name:    "Synapse: Security Logs",
			Status:  st,
			Summary: summary,
			Source:  "builtin_synapse",
			Metrics: []PluginMetric{
				{Name: "auth_failures_1h", Value: float64(authFail), Unit: "", Warn: &wAuth, Crit: &cAuth},
				{Name: "sudo_failures_1h", Value: float64(lockouts), Unit: "", Warn: &wSudo, Crit: &cSudo},
				{Name: "security_errors_1h", Value: float64(secErr), Unit: "", Warn: &wErr, Crit: &cErr},
			},
		}
	}

	if runtime.GOOS == "darwin" {
		if logBin, err := exec.LookPath("log"); err == nil {
			cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
			out, oerr := exec.CommandContext(cctx, logBin, "show", "--last", "1h", "--style", "syslog",
				"--predicate", `(process == "sshd" OR process == "sudo" OR process == "authd")`).Output()
			cancel()
			if oerr == nil {
				authFail, sudoFail, secErr := parseSecurityLogLines(string(out))
				st := "OK"
				if authFail >= int(cAuth) || sudoFail >= int(cSudo) || secErr >= int(cErr) {
					st = "CRIT"
				} else if authFail >= int(wAuth) || sudoFail >= int(wSudo) || secErr >= int(wErr) {
					st = "WARN"
				}
				return &PluginResult{
					Name:    "Synapse: Security Logs",
					Status:  st,
					Summary: fmt.Sprintf("macOS Unified Log (1h): Falhas auth %d · Sudo %d · Erros segurança %d", authFail, sudoFail, secErr),
					Source:  "builtin_synapse",
					Metrics: []PluginMetric{
						{Name: "auth_failures_1h", Value: float64(authFail), Unit: "", Warn: &wAuth, Crit: &cAuth},
						{Name: "sudo_failures_1h", Value: float64(sudoFail), Unit: "", Warn: &wSudo, Crit: &cSudo},
						{Name: "security_errors_1h", Value: float64(secErr), Unit: "", Warn: &wErr, Crit: &cErr},
					},
				}
			}
		}
		return securityLogsUnavailable(wAuth, cAuth, wSudo, cSudo, wErr, cErr)
	}

	return nil
}

func securityLogsUnavailable(wAuth, cAuth, wSudo, cSudo, wErr, cErr float64) *PluginResult {
	return securityLogsUnavailableWithReason("", wAuth, cAuth, wSudo, cSudo, wErr, cErr)
}

func securityLogsUnavailableWithReason(reason string, wAuth, cAuth, wSudo, cSudo, wErr, cErr float64) *PluginResult {
	summary := "Logs de segurança indisponíveis: falha de leitura ou permissão"
	reason = strings.Join(strings.Fields(strings.ReplaceAll(reason, "|", " ")), " ")
	if reason != "" {
		if len([]rune(reason)) > 200 {
			reason = string([]rune(reason)[:200])
		}
		summary += " — " + reason
	}
	return &PluginResult{
		Name: "Synapse: Security Logs", Status: "UNKNOWN",
		Summary: summary,
		Source:  "builtin_synapse",
		Metrics: []PluginMetric{
			{Name: "auth_failures_1h", Value: 0, Unit: "", Warn: &wAuth, Crit: &cAuth},
			{Name: "sudo_failures_1h", Value: 0, Unit: "", Warn: &wSudo, Crit: &cSudo},
			{Name: "security_errors_1h", Value: 0, Unit: "", Warn: &wErr, Crit: &cErr},
		},
	}
}
