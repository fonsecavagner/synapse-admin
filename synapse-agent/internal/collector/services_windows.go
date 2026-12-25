//go:build windows

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"time"
)

type winSvcRow struct {
	Name        string `json:"Name"`
	DisplayName string `json:"DisplayName"`
	Status      any    `json:"Status"`
	StartType   any    `json:"StartType"`
}

// CollectServices queries Windows Service Control Manager via PowerShell.
func CollectServices(ctx context.Context, monitored []string) []ServiceMetric {
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	script := `Get-Service | Select-Object Name,DisplayName,@{n='Status';e={$_.Status.ToString()}},@{n='StartType';e={$_.StartType.ToString()}} | ConvertTo-Json -Compress`
	cmd := exec.CommandContext(cctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", psUtf8Prefix+script)
	out, err := cmd.Output()
	if err != nil || len(out) == 0 {
		return nil
	}
	var rows []winSvcRow
	if err := json.Unmarshal(out, &rows); err != nil {
		var single winSvcRow
		if err2 := json.Unmarshal(out, &single); err2 == nil && single.Name != "" {
			rows = []winSvcRow{single}
		} else {
			return nil
		}
	}

	byName := make(map[string]ServiceMetric, len(rows))
	for _, r := range rows {
		st := strings.ToLower(strings.TrimSpace(toString(r.Status)))
		norm := "stopped"
		switch st {
		case "running", "4":
			norm = "running"
		case "stopped", "1":
			norm = "stopped"
		case "paused", "7":
			norm = "stopped"
		default:
			if strings.Contains(st, "start") || strings.Contains(st, "run") {
				norm = "running"
			}
		}
		sm := ServiceMetric{
			Name:        r.Name,
			DisplayName: r.DisplayName,
			Status:      norm,
			StartType:   toString(r.StartType),
		}
		byName[strings.ToLower(r.Name)] = sm
	}
	return EnrichAndSelectServices(byName, monitored)
}

func toString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	b, _ := json.Marshal(v)
	return strings.Trim(string(b), `"`)
}
