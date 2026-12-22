//go:build linux

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// CollectServices queries systemd units on Linux, prioritizing monitored services plus failed/active units.
func CollectServices(ctx context.Context, monitored []string) []ServiceMetric {
	byName := make(map[string]ServiceMetric)
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(cctx, "systemctl", "list-units", "--type=service", "--all", "--no-pager", "--no-legend", "--plain")
	if out, err := cmd.Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			unit := strings.TrimSuffix(fields[0], ".service")
			active := strings.ToLower(fields[2])
			sub := strings.ToLower(fields[3])
			status := mapSystemdState(active, sub)
			desc := ""
			if len(fields) > 4 {
				desc = strings.Join(fields[4:], " ")
			}
			byName[strings.ToLower(unit)] = ServiceMetric{
				Name:        unit,
				DisplayName: desc,
				Status:      status,
			}
		}
	}

	// Also detect installed unit files for well-known Linux services that may currently be stopped/disabled.
	ufCtx, ufCancel := context.WithTimeout(ctx, 4*time.Second)
	if ufOut, err := exec.CommandContext(ufCtx, "systemctl", "list-unit-files", "--type=service", "--no-pager", "--no-legend", "--plain").Output(); err == nil {
		for _, line := range strings.Split(string(ufOut), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			unit := strings.TrimSuffix(fields[0], ".service")
			if strings.HasSuffix(unit, "@") {
				continue
			}
			key := strings.ToLower(unit)
			if _, exists := byName[key]; exists {
				sm := byName[key]
				if sm.StartType == "" {
					sm.StartType = fields[1]
					byName[key] = sm
				}
				continue
			}
			if spec, ok := MatchKnownService(unit); ok {
				byName[key] = ServiceMetric{
					Name:        unit,
					DisplayName: spec.Label,
					Status:      "stopped",
					StartType:   fields[1],
					Category:    spec.Category,
					Known:       true,
				}
			}
		}
	}
	ufCancel()

	// Ensure explicitly monitored services are checked even if not listed above.
	for _, raw := range monitored {
		svc := strings.TrimSuffix(strings.TrimSpace(raw), ".service")
		if svc == "" {
			continue
		}
		key := strings.ToLower(svc)
		if _, exists := byName[key]; exists {
			continue
		}
		ic, icancel := context.WithTimeout(ctx, 2*time.Second)
		out, _ := exec.CommandContext(ic, "systemctl", "is-active", svc+".service").Output()
		icancel()
		state := strings.ToLower(strings.TrimSpace(string(out)))
		if state == "" {
			state = "stopped"
		}
		byName[key] = ServiceMetric{
			Name:   svc,
			Status: mapSystemdState(state, state),
		}
	}

	return EnrichAndSelectServices(byName, monitored)
}

func mapSystemdState(active, sub string) string {
	switch {
	case active == "failed" || sub == "failed":
		return "failed"
	case active == "active" && (sub == "running" || sub == "exited" || sub == "active"):
		return "running"
	case active == "activating" || active == "reloading":
		return "running"
	case active == "inactive" || active == "deactivating" || sub == "dead":
		return "stopped"
	default:
		return "unknown"
	}
}
