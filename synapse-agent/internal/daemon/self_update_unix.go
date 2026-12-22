//go:build !windows

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func replaceAgentExecutable(target, staged, expectedSHA, _ string) error {
	target, _ = filepath.Abs(target)
	staged, _ = filepath.Abs(staged)
	if filepath.Dir(target) != filepath.Dir(staged) || !strings.HasPrefix(filepath.Base(staged), ".synapse-agent-update-") {
		return errors.New("caminho temporário de atualização fora do diretório do agente")
	}
	data, err := os.ReadFile(staged)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(data)
	if !strings.EqualFold(hex.EncodeToString(digest[:]), expectedSHA) {
		return errors.New("hash do binário temporário não confere")
	}
	previous, err := os.ReadFile(target)
	if err != nil {
		return fmt.Errorf("não foi possível preservar o executável anterior: %w", err)
	}
	previousInfo, err := os.Stat(target)
	if err != nil {
		return err
	}
	if err := os.Rename(staged, target); err != nil {
		return fmt.Errorf("falha ao substituir executável do agente: %w", err)
	}
	if err := syscall.Exec(target, os.Args, os.Environ()); err != nil {
		rollback, createErr := os.CreateTemp(filepath.Dir(target), ".synapse-agent-rollback-*")
		if createErr == nil {
			_, createErr = rollback.Write(previous)
			if createErr == nil {
				createErr = rollback.Chmod(previousInfo.Mode().Perm())
			}
			if createErr == nil {
				createErr = rollback.Sync()
			}
			rollbackPath := rollback.Name()
			if closeErr := rollback.Close(); createErr == nil {
				createErr = closeErr
			}
			if createErr == nil {
				createErr = os.Rename(rollbackPath, target)
			}
			if createErr != nil {
				_ = os.Remove(rollback.Name())
				return fmt.Errorf("reinício falhou (%v) e rollback do executável falhou (%v)", err, createErr)
			}
		} else {
			return fmt.Errorf("reinício falhou (%v) e não foi possível restaurar o binário anterior (%v)", err, createErr)
		}
		return fmt.Errorf("binário atualizado, mas não foi possível reiniciar o processo; executável anterior restaurado: %w", err)
	}
	return nil
}

func runAgentUpdateHelper(_ []string) error {
	return errors.New("helper interno de atualização só está disponível no Windows")
}
