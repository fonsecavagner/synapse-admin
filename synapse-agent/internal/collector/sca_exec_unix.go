//go:build !windows

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"errors"
	"os/exec"
)

// scaCommand resolve o interpretador POSIX: /bin/sh (dash, busybox ash, bash em modo sh).
func scaCommand(scriptPath string) (string, []string, error) {
	for _, sh := range []string{"sh", "bash"} {
		if p, err := exec.LookPath(sh); err == nil {
			return p, []string{scriptPath}, nil
		}
	}
	return "", nil, errors.New("interpretador POSIX (sh) indisponível neste host")
}

func execCommandContext(ctx context.Context, name string, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, name, args...)
}
