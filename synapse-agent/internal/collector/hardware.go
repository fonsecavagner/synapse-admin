// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"
	gopsnet "github.com/shirou/gopsutil/v4/net"
)

// CollectHardware gathers basic hardware & OS inventory across Linux, Windows and macOS.
func CollectHardware(ctx context.Context) *HardwareInfo {
	hw := &HardwareInfo{
		Architecture: runtime.GOARCH,
		CPUThreads:   runtime.NumCPU(),
	}

	if info, err := host.InfoWithContext(ctx); err == nil && info != nil {
		hw.Hostname = info.Hostname
		hw.OSName = info.Platform
		if hw.OSName == "" {
			hw.OSName = info.OS
		}
		hw.OSVersion = info.PlatformVersion
		hw.KernelVersion = info.KernelVersion
		if info.KernelArch != "" {
			hw.Architecture = info.KernelArch
		}
		hw.VirtualizationSystem = info.VirtualizationSystem
		hw.VirtualizationRole = info.VirtualizationRole
	}
	if hw.Hostname == "" {
		if h, err := os.Hostname(); err == nil {
			hw.Hostname = h
		}
	}

	if infos, err := cpu.InfoWithContext(ctx); err == nil && len(infos) > 0 {
		hw.CPUModel = strings.TrimSpace(infos[0].ModelName)
		if hw.CPUModel == "" {
			hw.CPUModel = strings.TrimSpace(infos[0].VendorID)
		}
	}
	if phys, err := cpu.CountsWithContext(ctx, false); err == nil && phys > 0 {
		hw.CPUCores = phys
	} else {
		hw.CPUCores = runtime.NumCPU()
	}
	if logical, err := cpu.CountsWithContext(ctx, true); err == nil && logical > 0 {
		hw.CPUThreads = logical
	}

	if vm, err := mem.VirtualMemoryWithContext(ctx); err == nil && vm != nil {
		hw.RAMTotalBytes = vm.Total
	}

	populateBoardDetails(ctx, hw)

	if parts, err := disk.PartitionsWithContext(ctx, false); err == nil {
		seen := make(map[string]struct{})
		for _, pt := range parts {
			mp := strings.TrimSpace(pt.Mountpoint)
			if mp == "" || isVirtualFS(strings.ToLower(pt.Fstype), mp) {
				continue
			}
			if _, dup := seen[mp]; dup {
				continue
			}
			seen[mp] = struct{}{}
			u, err := disk.UsageWithContext(ctx, mp)
			if err != nil || u == nil || u.Total == 0 {
				continue
			}
			hw.Disks = append(hw.Disks, HardwareDiskInfo{
				Device:     pt.Device,
				Mountpoint: mp,
				Fstype:     pt.Fstype,
				TotalBytes: u.Total,
			})
		}
	}

	if ifaces, err := gopsnet.InterfacesWithContext(ctx); err == nil {
		for _, iface := range ifaces {
			lname := strings.ToLower(iface.Name)
			if lname == "lo" || strings.HasPrefix(lname, "lo0") {
				continue
			}
			addrs := make([]string, 0, len(iface.Addrs))
			for _, a := range iface.Addrs {
				if strings.TrimSpace(a.Addr) != "" {
					addrs = append(addrs, a.Addr)
				}
			}
			if iface.HardwareAddr == "" && len(addrs) == 0 {
				continue
			}
			hw.NICs = append(hw.NICs, HardwareNICInfo{
				Name:      iface.Name,
				MAC:       iface.HardwareAddr,
				Addresses: addrs,
				MTU:       iface.MTU,
			})
		}
	}

	return hw
}

func populateBoardDetails(ctx context.Context, hw *HardwareInfo) {
	switch runtime.GOOS {
	case "linux":
		hw.Manufacturer = readFirstLine("/sys/class/dmi/id/sys_vendor", "/sys/class/dmi/id/board_vendor")
		hw.Model = readFirstLine("/sys/class/dmi/id/product_name", "/sys/class/dmi/id/board_name", "/proc/device-tree/model")
		hw.SerialNumber = readFirstLine("/sys/class/dmi/id/product_serial", "/sys/class/dmi/id/board_serial")
		hw.BIOSVersion = readFirstLine("/sys/class/dmi/id/bios_version")
	case "darwin":
		hw.Manufacturer = "Apple"
		out := runQuickCmd(ctx, "system_profiler", "SPHardwareDataType")
		for _, line := range strings.Split(out, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "Model Name:") {
				hw.Model = strings.TrimSpace(strings.TrimPrefix(trimmed, "Model Name:"))
			} else if strings.HasPrefix(trimmed, "Model Identifier:") && hw.Model == "" {
				hw.Model = strings.TrimSpace(strings.TrimPrefix(trimmed, "Model Identifier:"))
			} else if strings.HasPrefix(trimmed, "Serial Number") {
				if idx := strings.Index(trimmed, ":"); idx >= 0 {
					hw.SerialNumber = strings.TrimSpace(trimmed[idx+1:])
				}
			} else if strings.HasPrefix(trimmed, "System Firmware Version:") || strings.HasPrefix(trimmed, "Boot ROM Version:") {
				if idx := strings.Index(trimmed, ":"); idx >= 0 {
					hw.BIOSVersion = strings.TrimSpace(trimmed[idx+1:])
				}
			}
		}
	case "windows":
		script := `$cs=Get-CimInstance Win32_ComputerSystem; $b=Get-CimInstance Win32_BIOS; "$($cs.Manufacturer)|$($cs.Model)|$($b.SerialNumber)|$($b.SMBIOSBIOSVersion)"`
		out := strings.TrimSpace(runQuickCmd(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", psUtf8Prefix+script))
		parts := strings.Split(out, "|")
		if len(parts) >= 4 {
			hw.Manufacturer = strings.TrimSpace(parts[0])
			hw.Model = strings.TrimSpace(parts[1])
			hw.SerialNumber = strings.TrimSpace(parts[2])
			hw.BIOSVersion = strings.TrimSpace(parts[3])
		}
	}
}

func readFirstLine(paths ...string) string {
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		val := strings.TrimSpace(strings.ReplaceAll(string(raw), "\x00", ""))
		if val != "" && !strings.EqualFold(val, "To be filled by O.E.M.") && !strings.EqualFold(val, "Default string") {
			return val
		}
	}
	return ""
}

func runQuickCmd(ctx context.Context, name string, args ...string) string {
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return string(out)
}
