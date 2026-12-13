package collector

import (
	"context"
	"fmt"
	"io"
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

	// 3. Cached every 5 min: Docker, OS Updates/Reboot, and Security Logs
	synapseBuiltinMu.Lock()
	useCache := !synapseSlowCacheAt.IsZero() && time.Since(synapseSlowCacheAt) < synapseSlowCacheInterval
	cached := append([]PluginResult(nil), synapseSlowCachedResults...)
	synapseBuiltinMu.Unlock()

	if useCache {
		results = append(results, cached...)
		return results
	}

	slow := make([]PluginResult, 0, 3)
	if res := checkDockerContainers(ctx); res != nil {
		slow = append(slow, *res)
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

func checkDockerContainers(ctx context.Context) *PluginResult {
	path, err := exec.LookPath("docker")
	if err != nil {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, path, "ps", "-a", "--format", "{{.State}}|{{.Status}}").Output()
	if err != nil {
		return nil
	}
	running, stopped, unhealthy := 0, 0, 0
	for _, raw := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "|", 2)
		state := strings.ToLower(strings.TrimSpace(parts[0]))
		detail := ""
		if len(parts) > 1 {
			detail = strings.ToLower(parts[1])
		}
		if state == "running" {
			running++
		} else {
			stopped++
		}
		if strings.Contains(detail, "unhealthy") {
			unhealthy++
		}
	}
	status := "OK"
	if unhealthy > 0 {
		status = "CRIT"
	}
	return &PluginResult{
		Name:    "Synapse: Docker Containers",
		Status:  status,
		Summary: fmt.Sprintf("Rodando: %d · Parados: %d · Unhealthy: %d", running, stopped, unhealthy),
		Source:  "builtin_synapse",
		Metrics: []PluginMetric{
			{Name: "docker_running", Value: float64(running), Unit: ""},
			{Name: "docker_stopped", Value: float64(stopped), Unit: ""},
			{Name: "docker_unhealthy", Value: float64(unhealthy), Unit: ""},
		},
	}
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
		wSec := 1.0
		return &PluginResult{
			Name:    "Synapse: OS Updates & Reboot",
			Status:  st,
			Summary: summary,
			Source:  "builtin_synapse",
			Metrics: []PluginMetric{
				{Name: "updates_pending", Value: float64(pending), Unit: "", Warn: &wUpd},
				{Name: "security_updates_pending", Value: float64(secPending), Unit: "", Warn: &wSec, Crit: &cSec},
				{Name: "reboot_required", Value: rebootReq, Unit: ""},
			},
		}
	}

	if runtime.GOOS == "windows" {
		cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		psScript := strings.Join([]string{
			`$rb = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')`,
			`$rbVal = if ($rb) { 1 } else { 0 }`,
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
		return &PluginResult{
			Name:    "Synapse: OS Updates & Reboot",
			Status:  st,
			Summary: msg,
			Source:  "builtin_synapse",
			Metrics: []PluginMetric{
				{Name: "updates_pending", Value: float64(pending), Unit: "", Warn: &wUpd},
				{Name: "security_updates_pending", Value: float64(secPending), Unit: "", Warn: &wSec, Crit: &cSec},
				{Name: "reboot_required", Value: rebootReq, Unit: ""},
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

		// Prefer journalctl for exact last-1h window across auth/security/kernel logs
		if jPath, err := exec.LookPath("journalctl"); err == nil {
			cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			out, oerr := exec.CommandContext(cctx, jPath, "--since", "1 hour ago", "-p", "warning..emerg", "--no-pager", "-n", "400").Output()
			cancel()
			if oerr == nil && len(out) > 0 {
				combined.Write(out)
				combined.WriteByte('\n')
				sources = append(sources, "journald(1h)")
				usedJournal = true
			}
		}

		// Also inspect standard Linux security log files when readable (if journalctl didn't cover auth)
		for _, logPath := range []string{"/var/log/auth.log", "/var/log/secure", "/var/log/fail2ban.log"} {
			if tail, ok := readFileTail(logPath, 192*1024); ok {
				if !usedJournal || strings.HasSuffix(logPath, "fail2ban.log") {
					combined.WriteString(tail)
					combined.WriteByte('\n')
				}
				sources = append(sources, logPath)
			}
		}

		if len(sources) == 0 {
			return &PluginResult{
				Name:    "Synapse: Security Logs",
				Status:  "OK",
				Summary: "Logs de segurança sem eventos acessíveis (execute o agente como serviço/root para leitura completa de auth.log/journald)",
				Source:  "builtin_synapse",
				Metrics: []PluginMetric{
					{Name: "auth_failures_1h", Value: 0, Unit: "", Warn: &wAuth, Crit: &cAuth},
					{Name: "sudo_failures_1h", Value: 0, Unit: "", Warn: &wSudo, Crit: &cSudo},
					{Name: "security_errors_1h", Value: 0, Unit: "", Warn: &wErr, Crit: &cErr},
				},
			}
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
		cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		psScript := strings.Join([]string{
			`$since = (Get-Date).AddHours(-1)`,
			`$auth = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625,4771; StartTime=$since} -ErrorAction SilentlyContinue).Count`,
			`$lock = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4740; StartTime=$since} -ErrorAction SilentlyContinue).Count`,
			`$auditClr = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=1102; StartTime=$since} -ErrorAction SilentlyContinue).Count`,
			`$def = @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1116,1117; StartTime=$since} -ErrorAction SilentlyContinue).Count`,
			`$secErr = $auditClr + $def`,
			`"$auth|$lock|$secErr"`,
		}, "; ")
		out, err := exec.CommandContext(cctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", psScript).Output()
		if err != nil {
			return nil
		}
		parts := strings.Split(strings.TrimSpace(string(out)), "|")
		authFail, lockouts, secErr := 0, 0, 0
		if len(parts) >= 3 {
			authFail, _ = strconv.Atoi(strings.TrimSpace(parts[0]))
			lockouts, _ = strconv.Atoi(strings.TrimSpace(parts[1]))
			secErr, _ = strconv.Atoi(strings.TrimSpace(parts[2]))
		}
		st := "OK"
		if authFail >= int(cAuth) || lockouts >= int(cSudo) || secErr >= 1 {
			st = "CRIT"
		} else if authFail >= int(wAuth) || lockouts >= int(wSudo) {
			st = "WARN"
		}
		summary := fmt.Sprintf("Event Log Security (1h): Logons falhos %d · Contas bloqueadas %d · Alertas Defender/Auditoria %d",
			authFail, lockouts, secErr)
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
	}

	return nil
}
