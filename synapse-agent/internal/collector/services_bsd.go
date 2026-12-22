//go:build freebsd || openbsd || netbsd

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// CollectServices queries rc.d services on FreeBSD, OpenBSD, and NetBSD.
func CollectServices(ctx context.Context, monitored []string) []ServiceMetric {
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	byName := make(map[string]ServiceMetric)

	// OpenBSD: rcctl ls started
	if rcctlPath, err := exec.LookPath("rcctl"); err == nil {
		if out, err := exec.CommandContext(cctx, rcctlPath, "ls", "started").Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				name := strings.TrimSpace(line)
				if name == "" {
					continue
				}
				byName[strings.ToLower(name)] = ServiceMetric{
					Name:   name,
					Status: "running",
				}
			}
		}
		return EnrichAndSelectServices(byName, monitored)
	}

	// FreeBSD / NetBSD: service -e lists enabled rc scripts
	if svcPath, err := exec.LookPath("service"); err == nil {
		if out, err := exec.CommandContext(cctx, svcPath, "-e").Output(); err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				p := strings.TrimSpace(line)
				if p == "" {
					continue
				}
				name := filepath.Base(p)
				byName[strings.ToLower(name)] = ServiceMetric{
					Name:   name,
					Status: "running",
				}
			}
		}
	}

	return EnrichAndSelectServices(byName, monitored)
}
