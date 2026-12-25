// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

//go:build windows

package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"time"
)

const windowsBlockDevicesScript = `$ErrorActionPreference='SilentlyContinue'
$out = @(Get-PhysicalDisk | ForEach-Object {
  $t = 'hdd'
  if ("$($_.MediaType)" -match 'SSD') { $t = 'ssd' }
  if ("$($_.BusType)" -match 'NVMe') { $t = 'nvme' }
  [pscustomobject]@{ id = [string]$_.UniqueId; name = [string]$_.FriendlyName; model = [string]$_.FriendlyName;
    serial = [string]$_.SerialNumber; size_bytes = [int64]$_.Size; rotational = ($t -eq 'hdd');
    removable = ($_.BusType -match 'USB'); type = $t; smart_supported = $true }
})
ConvertTo-Json -InputObject $out -Compress -Depth 3`

const windowsSmartScriptTemplate = `$ErrorActionPreference='SilentlyContinue'
$ids = @('__IDS__')
$out = @()
Get-PhysicalDisk | ForEach-Object {
  $id = [string]$_.UniqueId
  if ($ids -notcontains $id) { return }
  $c = $_ | Get-StorageReliabilityCounter
  $out += [pscustomobject]@{ id = $id; name = [string]$_.FriendlyName; model = [string]$_.FriendlyName;
    serial = [string]$_.SerialNumber; health = [string]$_.HealthStatus; operational = [string]$_.OperationalStatus;
    temperature_c = $c.Temperature; wear_percent = $c.Wear; read_errors = $c.ReadErrorsTotal;
    power_on_hours = $c.PowerOnHours }
}
ConvertTo-Json -InputObject $out -Compress -Depth 3`

func runPowerShell(ctx context.Context, script string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, smartCommandTimeout+10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", psUtf8Prefix+script)
	cmd.WaitDelay = 2 * time.Second
	configurePluginProcess(cmd)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

func f64Ptr(v *float64) *float64 {
	if v == nil {
		return nil
	}
	value := *v
	return &value
}

// ListBlockDevices lista os discos físicos (Get-PhysicalDisk).
func ListBlockDevices(ctx context.Context) []BlockDeviceInfo {
	out, err := runPowerShell(ctx, windowsBlockDevicesScript)
	if err != nil {
		return nil
	}
	var items []struct {
		ID         string `json:"id"`
		Name       string `json:"name"`
		Model      string `json:"model"`
		Serial     string `json:"serial"`
		SizeBytes  uint64 `json:"size_bytes"`
		Rotational bool   `json:"rotational"`
		Removable  bool   `json:"removable"`
		Type       string `json:"type"`
		Supported  bool   `json:"smart_supported"`
	}
	if json.Unmarshal([]byte(strings.TrimSpace(out)), &items) != nil {
		return nil
	}
	results := make([]BlockDeviceInfo, 0, len(items))
	for _, item := range items {
		if !ValidSmartDeviceID(item.ID) {
			continue
		}
		results = append(results, BlockDeviceInfo(item))
		if len(results) >= MaxSmartDevices {
			break
		}
	}
	return results
}

// CollectSMART lê HealthStatus, temperatura e desgaste via Get-StorageReliabilityCounter (somente leitura).
func CollectSMART(ctx context.Context, ids []string) []SmartDiskResult {
	ids = NormalizeSmartDeviceIDs(ids)
	if len(ids) == 0 {
		return nil
	}
	now := time.Now().UTC().Format(time.RFC3339)
	quoted := make([]string, 0, len(ids))
	for _, id := range ids {
		quoted = append(quoted, "'"+strings.ReplaceAll(id, "'", "''")+"'")
	}
	script := strings.Replace(windowsSmartScriptTemplate, "__IDS__", strings.Join(quoted, ","), 1)
	out, err := runPowerShell(ctx, script)
	var items []struct {
		ID           string   `json:"id"`
		Name         string   `json:"name"`
		Model        string   `json:"model"`
		Serial       string   `json:"serial"`
		Health       string   `json:"health"`
		Operational  string   `json:"operational"`
		TemperatureC *float64 `json:"temperature_c"`
		WearPercent  *float64 `json:"wear_percent"`
		ReadErrors   *float64 `json:"read_errors"`
		PowerOnHours *float64 `json:"power_on_hours"`
	}
	if err == nil {
		_ = json.Unmarshal([]byte(strings.TrimSpace(out)), &items)
	}
	byID := make(map[string]struct{}, len(items))
	results := make([]SmartDiskResult, 0, len(ids))
	for _, item := range items {
		byID[strings.ToLower(item.ID)] = struct{}{}
		health := strings.ToUpper(strings.TrimSpace(item.Health))
		res := SmartDiskResult{ID: item.ID, Name: item.Name, Model: item.Model, Serial: item.Serial,
			Health: "UNKNOWN", Available: true, CheckedAt: now,
			TemperatureC: f64Ptr(item.TemperatureC), WearPercent: f64Ptr(item.WearPercent),
			PowerOnHours: f64Ptr(item.PowerOnHours)}
		switch health {
		case "HEALTHY":
			res.Health = "PASSED"
		case "UNHEALTHY":
			res.Health = "FAILED"
		}
		if res.Health == "UNKNOWN" && strings.TrimSpace(item.Operational) == "OK" {
			res.Health = "PASSED"
		}
		res.Message = "Storage Reliability: " + strings.TrimSpace(item.Health) + " " + strings.TrimSpace(item.Operational)
		results = append(results, res)
	}
	for _, id := range ids {
		if _, ok := byID[strings.ToLower(id)]; ok {
			continue
		}
		msg := "disco não encontrado por Get-PhysicalDisk (selecione novamente na web)"
		if err != nil {
			msg = "PowerShell indisponível ou sem permissão: " + strings.TrimSpace(out)
		}
		results = append(results, SmartDiskResult{ID: id, Name: id, Health: "UNKNOWN", CheckedAt: now, Message: strings.TrimSpace(msg)[:200]})
	}
	return results
}
