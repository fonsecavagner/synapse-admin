// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"synapse-agent/internal/config"
	"synapse-agent/internal/transport"
)

var ErrUpdateScheduled = errors.New("atualização do agente agendada")
var releaseVersionRE = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)(?:[-+][A-Za-z0-9.-]+)?$`)

func isNewerAgentVersion(target, current string) bool {
	t := releaseVersionRE.FindStringSubmatch(target)
	c := releaseVersionRE.FindStringSubmatch(current)
	if t == nil || c == nil {
		return false
	}
	for i := 1; i <= 3; i++ {
		tv, _ := strconv.Atoi(t[i])
		cv, _ := strconv.Atoi(c[i])
		if tv != cv {
			return tv > cv
		}
	}
	return false
}

func applyRequestedAgentUpdate(ctx context.Context, client *transport.Client, update *transport.AgentUpdate, configPath string) error {
	if update == nil || !isNewerAgentVersion(update.Version, config.AgentVersion) {
		return nil
	}
	binary, err := client.DownloadAgentUpdate(ctx, update)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(binary)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), update.SHA256) {
		return errors.New("hash do binário mudou antes da gravação local")
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("não foi possível localizar o executável atual: %w", err)
	}
	exe, err = filepath.Abs(exe)
	if err != nil {
		return err
	}
	if configPath == "" {
		return errors.New("caminho de configuração ausente; atualização cancelada")
	}
	mode := os.FileMode(0755)
	if info, statErr := os.Stat(exe); statErr == nil {
		mode = info.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(exe), ".synapse-agent-update-*")
	if err != nil {
		return fmt.Errorf("não foi possível preparar binário temporário: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		_ = tmp.Close()
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err = tmp.Write(binary); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Chmod(mode); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = replaceAgentExecutable(exe, tmpPath, update.SHA256, configPath); err != nil {
		return err
	}
	cleanup = false
	return ErrUpdateScheduled
}

// AgentUpdateHelper is intentionally hidden from normal CLI help and accepts only fixed local paths.
func AgentUpdateHelper(args []string) error {
	return runAgentUpdateHelper(args)
}
