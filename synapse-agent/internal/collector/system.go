// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"math"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	gopsnet "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"

	"synapse-agent/internal/config"
)

// Collector maintains delta state (network counters and cached hardware inventory).
type Collector struct {
	mu                sync.Mutex
	lastNetTime       time.Time
	lastRxBytes       uint64
	lastTxBytes       uint64
	lastHardwareAt    time.Time
	cachedHardware    *HardwareInfo
	lastSNMPAt        time.Time
	cachedSNMP        []SNMPResult
	cachedSNMPTargets []config.SNMPTarget
	lastBlockAt       time.Time
	cachedBlock       []BlockDeviceInfo
	lastSmartAt       time.Time
	cachedSmart       []SmartDiskResult
	cachedSmartKey    string
}

// New creates a new stateful multi-platform system collector.
func New() *Collector {
	return &Collector{}
}

func (c *Collector) snmpPollDue(now time.Time, targets []config.SNMPTarget) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastSNMPAt.IsZero() || now.Sub(c.lastSNMPAt) >= time.Minute || !reflect.DeepEqual(targets, c.cachedSNMPTargets)
}

// Collect builds a complete telemetry Payload for one push cycle.
func (c *Collector) Collect(
	ctx context.Context,
	cfg *config.Config,
	forceHardware bool,
) Payload {
	collectStarted := time.Now()
	now := time.Now().UTC()
	p := Payload{
		AgentVersion:             config.AgentVersion,
		OS:                       runtime.GOOS,
		Arch:                     runtime.GOARCH,
		CollectedAt:              now.Format(time.RFC3339),
		SCASupportsPlatformScope: true,
	}

	if up, err := host.UptimeWithContext(ctx); err == nil {
		p.UptimeSeconds = up
	}

	p.CPU = collectCPU(ctx)
	p.Memory = collectMemory(ctx)
	p.Disks = collectDisks(ctx)
	p.Network = c.collectNetwork(ctx, now)
	p.TCPConnections = collectTCP(ctx)
	p.Services = CollectServices(ctx, cfg.MonitoredServices)
	p.Processes = collectProcesses(ctx, cfg.MonitoredProcesses, p.Memory.TotalBytes)
	p.Applications = collectApplicationInventory(ctx)

	c.mu.Lock()
	needHW := forceHardware || c.cachedHardware == nil || time.Since(c.lastHardwareAt) >= 6*time.Hour
	c.mu.Unlock()
	if needHW {
		hw := CollectHardware(ctx)
		c.mu.Lock()
		c.cachedHardware = hw
		c.lastHardwareAt = now
		c.mu.Unlock()
		p.Hardware = hw
	}

	targets := cfg.EffectiveSNMPTargets()
	if len(targets) > 0 {
		due := c.snmpPollDue(now, targets)
		c.mu.Lock()
		cached := append([]SNMPResult(nil), c.cachedSNMP...)
		c.mu.Unlock()
		if due {
			results := CollectSNMP(ctx, targets)
			c.mu.Lock()
			c.lastSNMPAt = now
			c.cachedSNMP = append([]SNMPResult(nil), results...)
			c.cachedSNMPTargets = append([]config.SNMPTarget(nil), targets...)
			cached = results
			c.mu.Unlock()
		}
		p.SNMPResults = cached
	}

	p.BlockDevices = c.blockDevices(ctx, now)
	p.SmartDisks = c.smartDisks(ctx, cfg.SmartDevices, now)

	allPlugins := make([]PluginResult, 0)
	allPlugins = append(allPlugins, CollectSynapseBuiltinChecks(ctx)...)
	if strings.TrimSpace(cfg.PluginsDir) != "" {
		allPlugins = append(allPlugins, CollectLocalPlugins(ctx, cfg.PluginsDir)...)
	}
	managedDir := strings.TrimSpace(cfg.ManagedPluginsDir)
	if managedDir == "" {
		managedDir = DefaultManagedPluginsDir(config.DefaultConfigPath())
	}
	allPlugins = append(allPlugins, SyncAndCollectRemotePlugins(ctx, cfg, managedDir)...)
	if cfg.SCALastRun != nil {
		p.SCA = cfg.SCALastRun
	}
	restAPIResults := CollectRESTAPIChecks(ctx, cfg.ServerRESTAPIChecks)
	allPlugins = append(allPlugins, restAPIResults...)
	allPlugins = append(allPlugins, CollectNativeChecks(ctx, cfg.ServerNativeChecks)...)
	allPlugins = filterDisabledPluginResults(allPlugins, cfg.DisabledPluginNames)
	if len(allPlugins) > 0 {
		p.LocalPlugins = allPlugins
	}
	p.CollectorMetrics = &CollectorMetrics{
		Goroutines: runtime.NumGoroutine(), NumChecks: len(restAPIResults),
		DurationMs: time.Since(collectStarted).Milliseconds(),
	}

	return p
}

// blockDevices lista os discos físicos (cache de 10 minutos; leitura barata no Linux).
func (c *Collector) blockDevices(ctx context.Context, now time.Time) []BlockDeviceInfo {
	c.mu.Lock()
	if !c.lastBlockAt.IsZero() && now.Sub(c.lastBlockAt) < 10*time.Minute && len(c.cachedBlock) > 0 {
		cached := append([]BlockDeviceInfo(nil), c.cachedBlock...)
		c.mu.Unlock()
		return cached
	}
	c.mu.Unlock()
	list := ListBlockDevices(ctx)
	c.mu.Lock()
	c.cachedBlock = append([]BlockDeviceInfo(nil), list...)
	c.lastBlockAt = now
	c.mu.Unlock()
	return list
}

// smartDisks coleta somente os discos escolhidos pelo administrador. Para não girar
// discos em repouso a cada ciclo, o resultado é reaproveitado por 5 minutos ou até
// a seleção mudar. smartctl roda sempre em modo somente leitura.
func (c *Collector) smartDisks(ctx context.Context, requested []string, now time.Time) []SmartDiskResult {
	ids := NormalizeSmartDeviceIDs(requested)
	if len(ids) == 0 {
		c.mu.Lock()
		c.cachedSmart, c.cachedSmartKey, c.lastSmartAt = nil, "", time.Time{}
		c.mu.Unlock()
		return nil
	}
	key := strings.Join(ids, ",")
	c.mu.Lock()
	if c.cachedSmartKey == key && !c.lastSmartAt.IsZero() && now.Sub(c.lastSmartAt) < 5*time.Minute && len(c.cachedSmart) > 0 {
		cached := append([]SmartDiskResult(nil), c.cachedSmart...)
		c.mu.Unlock()
		return cached
	}
	c.mu.Unlock()
	results := CollectSMART(ctx, ids)
	c.mu.Lock()
	c.cachedSmart = append([]SmartDiskResult(nil), results...)
	c.cachedSmartKey = key
	c.lastSmartAt = now
	c.mu.Unlock()
	return results
}

func filterDisabledPluginResults(results []PluginResult, disabledNames []string) []PluginResult {
	disabled := make(map[string]struct{}, len(disabledNames))
	for _, name := range disabledNames {
		key := strings.ToLower(strings.TrimSpace(name))
		if key != "" {
			disabled[key] = struct{}{}
		}
	}
	if len(disabled) == 0 {
		return results
	}
	filtered := make([]PluginResult, 0, len(results))
	for _, result := range results {
		if _, isDisabled := disabled[strings.ToLower(strings.TrimSpace(result.Name))]; !isDisabled {
			filtered = append(filtered, result)
		}
	}
	return filtered
}

func collectCPU(ctx context.Context) CPUMetrics {
	m := CPUMetrics{Cores: runtime.NumCPU()}
	if pcts, err := cpu.PercentWithContext(ctx, 250*time.Millisecond, false); err == nil && len(pcts) > 0 {
		m.Percent = round2(pcts[0])
	}
	if avg, err := load.AvgWithContext(ctx); err == nil && avg != nil {
		m.Load1m = round2(avg.Load1)
		m.Load5m = round2(avg.Load5)
		m.Load15m = round2(avg.Load15)
	}
	return m
}

func collectMemory(ctx context.Context) MemoryMetrics {
	var m MemoryMetrics
	if vm, err := mem.VirtualMemoryWithContext(ctx); err == nil && vm != nil {
		m.Percent = round2(vm.UsedPercent)
		m.UsedBytes = vm.Used
		m.TotalBytes = vm.Total
	}
	if sw, err := mem.SwapMemoryWithContext(ctx); err == nil && sw != nil {
		m.SwapPercent = round2(sw.UsedPercent)
		m.SwapUsed = sw.Used
		m.SwapTotal = sw.Total
	}
	return m
}

func collectDisks(ctx context.Context) []DiskMetric {
	parts, err := disk.PartitionsWithContext(ctx, false)
	if err != nil {
		return nil
	}
	seenMount := make(map[string]struct{})
	out := make([]DiskMetric, 0, len(parts))
	for _, pt := range parts {
		mp := strings.TrimSpace(pt.Mountpoint)
		if mp == "" {
			continue
		}
		fs := strings.ToLower(strings.TrimSpace(pt.Fstype))
		if isVirtualFS(fs, mp) {
			continue
		}
		if _, dup := seenMount[mp]; dup {
			continue
		}
		seenMount[mp] = struct{}{}
		usage, err := disk.UsageWithContext(ctx, mp)
		if err != nil || usage == nil || usage.Total == 0 {
			continue
		}
		out = append(out, DiskMetric{
			Device:     pt.Device,
			Mountpoint: mp,
			Fstype:     pt.Fstype,
			TotalBytes: usage.Total,
			UsedBytes:  usage.Used,
			Percent:    round2(usage.UsedPercent),
		})
	}
	return out
}

func isVirtualFS(fs, mountpoint string) bool {
	switch fs {
	case "tmpfs", "devtmpfs", "proc", "sysfs", "cgroup", "cgroup2", "devpts",
		"mqueue", "hugetlbfs", "debugfs", "tracefs", "securityfs", "pstore",
		"autofs", "squashfs", "overlay", "fusectl", "configfs", "nsfs", "ramfs", "rpc_pipefs":
		return true
	}
	if strings.HasPrefix(mountpoint, "/snap/") || strings.HasPrefix(mountpoint, "/run/") ||
		strings.HasPrefix(mountpoint, "/proc") || strings.HasPrefix(mountpoint, "/sys") {
		return true
	}
	return false
}

func (c *Collector) collectNetwork(ctx context.Context, now time.Time) NetworkMetrics {
	counters, err := gopsnet.IOCountersWithContext(ctx, true)
	if err != nil {
		return NetworkMetrics{}
	}
	var totalRx, totalTx uint64
	ifaces := make([]NetIfStats, 0, len(counters))
	for _, cnt := range counters {
		lname := strings.ToLower(cnt.Name)
		if lname == "lo" || strings.HasPrefix(lname, "lo0") || strings.HasPrefix(lname, "loopback") {
			continue
		}
		totalRx += cnt.BytesRecv
		totalTx += cnt.BytesSent
		ifaces = append(ifaces, NetIfStats{
			Name:      cnt.Name,
			BytesRecv: cnt.BytesRecv,
			BytesSent: cnt.BytesSent,
			Errin:     cnt.Errin,
			Errout:    cnt.Errout,
		})
	}
	m := NetworkMetrics{
		RxBytesTotal: totalRx,
		TxBytesTotal: totalTx,
		Interfaces:   ifaces,
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.lastNetTime.IsZero() {
		dt := now.Sub(c.lastNetTime).Seconds()
		if dt > 0.2 {
			if totalRx >= c.lastRxBytes {
				m.RxBytesPerSec = round2(float64(totalRx-c.lastRxBytes) / dt)
			}
			if totalTx >= c.lastTxBytes {
				m.TxBytesPerSec = round2(float64(totalTx-c.lastTxBytes) / dt)
			}
		}
	}
	c.lastNetTime = now
	c.lastRxBytes = totalRx
	c.lastTxBytes = totalTx
	return m
}

func collectTCP(ctx context.Context) TCPMetrics {
	conns, err := gopsnet.ConnectionsWithContext(ctx, "tcp")
	if err != nil {
		return TCPMetrics{}
	}
	var m TCPMetrics
	m.Total = len(conns)
	for _, cn := range conns {
		switch strings.ToUpper(cn.Status) {
		case "ESTABLISHED":
			m.Established++
		case "LISTEN":
			m.Listen++
		case "TIME_WAIT":
			m.TimeWait++
		case "CLOSE_WAIT":
			m.CloseWait++
		}
	}
	return m
}

func resolveProcessDisplayName(ctx context.Context, pr *process.Process, fallbackName string) string {
	name := strings.TrimSpace(fallbackName)
	low := strings.ToLower(name)
	genericInterpreters := map[string]bool{
		"python": true, "python3": true, "python3.10": true, "python3.11": true, "python3.12": true, "python3.13": true,
		"node": true, "nodejs": true, "java": true, "javaw.exe": true, "java.exe": true,
		"sh": true, "bash": true, "zsh": true, "dash": true, "ruby": true, "php": true, "perl": true,
		"pwsh": true, "powershell": true, "powershell.exe": true, "cmd.exe": true, "dotnet": true,
		"wscript.exe": true, "cscript.exe": true,
	}

	// On Linux, /proc/<pid>/comm is truncated to 15 chars; inspect exe/cmdline when truncated or generic.
	if name == "" || len(name) >= 15 || genericInterpreters[low] {
		if args, err := pr.CmdlineSliceWithContext(ctx); err == nil && len(args) > 0 {
			base0 := strings.TrimSpace(filepath.Base(args[0]))
			if base0 != "" && base0 != "." && base0 != "/" && !strings.HasPrefix(base0, "-") {
				if name == "" || len(name) >= 15 {
					name = base0
					low = strings.ToLower(name)
				}
			}
			if genericInterpreters[low] {
				for _, arg := range args[1:] {
					a := strings.TrimSpace(arg)
					if a == "" || strings.HasPrefix(a, "-") {
						continue
					}
					scriptName := strings.TrimSpace(filepath.Base(a))
					if scriptName != "" && scriptName != "." && scriptName != "/" {
						name = name + " (" + scriptName + ")"
						break
					}
				}
			}
		} else if exePath, err := pr.ExeWithContext(ctx); err == nil && strings.TrimSpace(exePath) != "" {
			baseExe := strings.TrimSpace(filepath.Base(exePath))
			if baseExe != "" && baseExe != "." && baseExe != "/" {
				name = baseExe
			}
		}
	}
	if len(name) > 64 {
		name = name[:61] + "..."
	}
	return name
}

func collectProcesses(ctx context.Context, monitoredNames []string, totalRAMBytes uint64) ProcessMetrics {
	procs, err := process.ProcessesWithContext(ctx)
	if err != nil {
		return ProcessMetrics{}
	}
	wanted := make(map[string]struct{}, len(monitoredNames))
	for _, w := range monitoredNames {
		trimmed := strings.ToLower(strings.TrimSpace(w))
		if trimmed != "" {
			wanted[trimmed] = struct{}{}
		}
	}

	entries := make([]ProcessEntry, 0, len(procs))
	matchedSet := make(map[string]struct{})
	for _, pr := range procs {
		rawName, err := pr.NameWithContext(ctx)
		if err != nil {
			rawName = ""
		}
		displayName := resolveProcessDisplayName(ctx, pr, rawName)
		if displayName == "" {
			continue
		}
		if _, ok := wanted[strings.ToLower(rawName)]; ok && rawName != "" {
			matchedSet[rawName] = struct{}{}
		} else if _, ok := wanted[strings.ToLower(displayName)]; ok {
			matchedSet[displayName] = struct{}{}
		}
		cpuPct, _ := pr.CPUPercentWithContext(ctx)
		memPct, _ := pr.MemoryPercentWithContext(ctx)
		var rss uint64
		if mi, err := pr.MemoryInfoWithContext(ctx); err == nil && mi != nil {
			rss = mi.RSS
		}
		memPctVal := float64(memPct)
		if memPctVal <= 0 && rss > 0 && totalRAMBytes > 0 {
			memPctVal = (float64(rss) / float64(totalRAMBytes)) * 100.0
		}
		entries = append(entries, ProcessEntry{
			PID:        pr.Pid,
			Name:       displayName,
			CPUPercent: round2(cpuPct),
			MemPercent: float32(round2(memPctVal)),
			RSSBytes:   rss,
		})
	}

	byCPU := make([]ProcessEntry, len(entries))
	copy(byCPU, entries)
	sort.Slice(byCPU, func(i, j int) bool { return byCPU[i].CPUPercent > byCPU[j].CPUPercent })
	if len(byCPU) > 10 {
		byCPU = byCPU[:10]
	}

	byMem := make([]ProcessEntry, len(entries))
	copy(byMem, entries)
	sort.Slice(byMem, func(i, j int) bool {
		if byMem[i].RSSBytes != byMem[j].RSSBytes {
			return byMem[i].RSSBytes > byMem[j].RSSBytes
		}
		return byMem[i].MemPercent > byMem[j].MemPercent
	})
	if len(byMem) > 10 {
		byMem = byMem[:10]
	}

	runningNames := make([]string, 0, len(matchedSet))
	for name := range matchedSet {
		runningNames = append(runningNames, name)
	}
	sort.Strings(runningNames)

	return ProcessMetrics{
		TotalCount:   len(procs),
		TopCPU:       byCPU,
		TopMemory:    byMem,
		RunningNames: runningNames,
	}
}

func round2(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Round(v*100) / 100
}
