// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

//go:build linux

package collector

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var smartDevicePrefixes = []string{"sd", "nvme", "hd", "xvd", "vd", "mmcblk", "md"}

func isPhysicalDiskName(name string) bool {
	for _, prefix := range smartDevicePrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

func readSysfs(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func smartTypeFor(name string, rotational bool) string {
	switch {
	case strings.HasPrefix(name, "nvme"):
		return "nvme"
	case strings.HasPrefix(name, "md"):
		return "raid"
	case strings.HasPrefix(name, "mmcblk"):
		return "mmc"
	case rotational:
		return "hdd"
	default:
		return "ssd"
	}
}

// ListBlockDevices lista os discos físicos de /sys/block (somente leitura, sem root).
func ListBlockDevices(_ context.Context) []BlockDeviceInfo {
	entries, err := os.ReadDir("/sys/block")
	if err != nil {
		return nil
	}
	out := make([]BlockDeviceInfo, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !isPhysicalDiskName(name) {
			continue
		}
		base := filepath.Join("/sys/block", name)
		sizeSectors, _ := strconv.ParseUint(readSysfs(filepath.Join(base, "size")), 10, 64)
		model := readSysfs(filepath.Join(base, "device", "model"))
		if model == "" {
			model = readSysfs(filepath.Join(base, "device", "../model"))
		}
		serial := readSysfs(filepath.Join(base, "device", "serial"))
		if serial == "" {
			serial = readSysfs(filepath.Join(base, "serial"))
		}
		rotational := readSysfs(filepath.Join(base, "queue", "rotational")) == "1"
		removable := readSysfs(filepath.Join(base, "removable")) == "1"
		typ := smartTypeFor(name, rotational)
		out = append(out, BlockDeviceInfo{
			ID: name, Name: "/dev/" + name, Model: strings.Join(strings.Fields(model), " "),
			Serial: strings.Join(strings.Fields(serial), " "), SizeBytes: sizeSectors * 512,
			Rotational: rotational, Removable: removable, Type: typ,
			Supported: typ != "raid" && typ != "mmc",
		})
		if len(out) >= MaxSmartDevices {
			break
		}
	}
	return out
}

func runSmartctl(ctx context.Context, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, smartCommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, "smartctl", args...)
	cmd.WaitDelay = 2 * time.Second
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	if cctx.Err() == context.DeadlineExceeded {
		err = errors.New("timeout")
	}
	return out.String(), err
}

// CollectSMART executa smartctl (somente leitura) nos discos escolhidos pelo administrador.
func CollectSMART(ctx context.Context, ids []string) []SmartDiskResult {
	ids = NormalizeSmartDeviceIDs(ids)
	if len(ids) == 0 {
		return nil
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, lookErr := exec.LookPath("smartctl")
	results := make([]SmartDiskResult, 0, len(ids))
	for _, id := range ids {
		res := SmartDiskResult{ID: id, Name: "/dev/" + id, Health: "UNKNOWN", CheckedAt: now}
		if lookErr != nil {
			res.Message = "smartctl não instalado no host (instale o pacote smartmontools)"
			results = append(results, res)
			continue
		}
		device := "/dev/" + id
		out, err := runSmartctl(ctx, "--json", "--health", "--attributes", "--nocheck=standby", device)
		exitStatus := 0
		if parsed, ok := parseSmartctlJSON(id, []byte(out)); ok {
			parsed.CheckedAt = now
			exitStatus = parsed.ExitStatus
			res = parsed
			res.Available = true
		} else {
			text, textErr := runSmartctl(ctx, "--health", "--attributes", device)
			if textErr != nil && err != nil {
				err = textErr
			}
			res = parseSmartctlText(id, text)
			res.CheckedAt = now
			res.Available = strings.TrimSpace(text) != ""
		}
		if res.Health == "PASSED" && !res.Available {
			res.Available = true
		}
		res.Message = smartResultMessage(res, err, exitStatus)
		if res.Health == "UNKNOWN" && strings.HasPrefix(id, "vd") {
			res.Message = "disco virtual (virtio) sem SMART; ignore este item"
		}
		results = append(results, res)
	}
	return results
}
