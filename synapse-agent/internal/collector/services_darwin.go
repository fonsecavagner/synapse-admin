//go:build darwin

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// CollectServices queries launchd jobs on macOS.
func CollectServices(ctx context.Context, monitored []string) []ServiceMetric {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	out, err := exec.CommandContext(cctx, "launchctl", "list").Output()
	if err != nil {
		return nil
	}

	byName := make(map[string]ServiceMetric)
	for i, line := range strings.Split(string(out), "\n") {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		pid := fields[0]
		exitCode := fields[1]
		label := fields[2]
		status := "stopped"
		if pid != "-" {
			status = "running"
		} else if exitCode != "0" && exitCode != "-" {
			status = "failed"
		}
		byName[strings.ToLower(label)] = ServiceMetric{
			Name:   label,
			Status: status,
		}
	}
	return EnrichAndSelectServices(byName, monitored)
}
