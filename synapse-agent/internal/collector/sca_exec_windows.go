//go:build windows

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"errors"
	"os/exec"
)

// scaCommand usa o Windows PowerShell nativo em modo não interativo e sem perfil.
func scaCommand(scriptPath string) (string, []string, error) {
	p, err := exec.LookPath("powershell.exe")
	if err != nil {
		return "", nil, errors.New("Windows PowerShell indisponível neste host")
	}
	return p, []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath}, nil
}

func execCommandContext(ctx context.Context, name string, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, name, args...)
}
