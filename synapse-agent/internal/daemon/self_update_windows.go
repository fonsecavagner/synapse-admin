//go:build windows

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const windowsCreateNoWindow = 0x08000000
const windowsDetachedProcess = 0x00000008

func replaceAgentExecutable(target, staged, expectedSHA, configPath string) error {
	target, _ = filepath.Abs(target)
	staged, _ = filepath.Abs(staged)
	if !strings.EqualFold(filepath.Base(target), "synapse-agent.exe") || filepath.Dir(target) != filepath.Dir(staged) || !strings.HasPrefix(filepath.Base(staged), ".synapse-agent-update-") {
		return errors.New("atualização automática exige o caminho padrão do agente Windows")
	}
	helper, err := os.CreateTemp(filepath.Dir(target), ".synapse-agent-helper-*.exe")
	if err != nil {
		return err
	}
	helperPath := helper.Name()
	if err := helper.Close(); err != nil {
		_ = os.Remove(helperPath)
		return err
	}
	if err := copyFile(target, helperPath); err != nil {
		_ = os.Remove(helperPath)
		return fmt.Errorf("não foi possível preparar helper de atualização: %w", err)
	}
	cmd := exec.Command(helperPath, "__apply-agent-update", strconv.Itoa(os.Getpid()), staged, target, expectedSHA, configPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windowsDetachedProcess | windowsCreateNoWindow}
	if err := cmd.Start(); err != nil {
		_ = os.Remove(helperPath)
		return fmt.Errorf("não foi possível iniciar helper de atualização: %w", err)
	}
	// The helper waits for this exact process to exit before replacing its executable.
	os.Exit(0)
	return nil
}

func runAgentUpdateHelper(args []string) error {
	if len(args) != 5 {
		return errors.New("argumentos internos de atualização inválidos")
	}
	pid, err := strconv.Atoi(args[0])
	if err != nil || pid <= 0 {
		return errors.New("identificador do processo de origem inválido")
	}
	staged, err := filepath.Abs(args[1])
	if err != nil {
		return err
	}
	target, err := filepath.Abs(args[2])
	if err != nil {
		return err
	}
	helperExe, err := os.Executable()
	if err != nil {
		return err
	}
	helperExe, _ = filepath.Abs(helperExe)
	dir := filepath.Dir(target)
	if filepath.Dir(staged) != dir || filepath.Dir(helperExe) != dir || !strings.EqualFold(filepath.Base(target), "synapse-agent.exe") || !strings.HasPrefix(filepath.Base(staged), ".synapse-agent-update-") || !strings.HasPrefix(filepath.Base(helperExe), ".synapse-agent-helper-") {
		return errors.New("caminhos do helper de atualização não permitidos")
	}
	defer func() { _ = os.Remove(helperExe) }()

	process, err := syscall.OpenProcess(syscall.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return fmt.Errorf("não foi possível aguardar o agente atual: %w", err)
	}
	defer syscall.CloseHandle(process)
	if _, err := syscall.WaitForSingleObject(process, syscall.INFINITE); err != nil {
		return fmt.Errorf("falha aguardando o agente atual: %w", err)
	}
	// O processo pode terminar alguns instantes antes de o SCM sair de STOP_PENDING.
	// Esperar pelo estado autoritativo evita falha ao reiniciar e rollback espúrio.
	if err := exec.Command("sc.exe", "query", "SynapseAgent").Run(); err == nil {
		if err := waitForServiceStopped(30 * time.Second); err != nil {
			return fmt.Errorf("serviço não confirmou parada antes da substituição: %w", err)
		}
	}

	data, err := os.ReadFile(staged)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(data)
	if !strings.EqualFold(hex.EncodeToString(digest[:]), args[3]) {
		return errors.New("hash do binário temporário não confere")
	}
	backupFile, err := os.CreateTemp(dir, ".synapse-agent-backup-*.exe")
	if err != nil {
		return err
	}
	backup := backupFile.Name()
	if err := backupFile.Close(); err != nil {
		_ = os.Remove(backup)
		return err
	}
	_ = os.Remove(backup)
	if err := os.Rename(target, backup); err != nil {
		return fmt.Errorf("não foi possível preservar o binário anterior: %w", err)
	}
	if err := os.Rename(staged, target); err != nil {
		_ = os.Rename(backup, target)
		return fmt.Errorf("não foi possível instalar o binário novo: %w", err)
	}

	configPath := args[4]
	serviceMode, processID, startErr := startUpdatedAgent(target, configPath)
	if startErr == nil {
		if serviceMode {
			startErr = waitForServiceRunning(30 * time.Second)
		} else {
			startErr = waitForProcessRunning(processID, 30*time.Second)
		}
	}
	if startErr == nil {
		// Retain a rollback copy until the new service/process has survived a short observation window.
		time.Sleep(30 * time.Second)
		if serviceMode {
			startErr = waitForServiceRunning(2 * time.Second)
		} else {
			startErr = waitForProcessRunning(processID, 2*time.Second)
		}
	}
	if startErr != nil {
		if serviceMode {
			_ = exec.Command("sc.exe", "stop", "SynapseAgent").Run()
			_ = waitForServiceStopped(10 * time.Second)
		} else if processID > 0 {
			_ = exec.Command("taskkill.exe", "/PID", strconv.FormatUint(uint64(processID), 10), "/F").Run()
		}
		_ = os.Remove(target)
		if restoreErr := os.Rename(backup, target); restoreErr != nil {
			return fmt.Errorf("atualização falhou (%v) e rollback falhou (%v)", startErr, restoreErr)
		}
		_, _, _ = startUpdatedAgent(target, configPath)
		return startErr
	}
	_ = os.Remove(backup)
	return nil
}

func startUpdatedAgent(target, configPath string) (bool, uint32, error) {
	if err := exec.Command("sc.exe", "query", "SynapseAgent").Run(); err == nil {
		if err := exec.Command("sc.exe", "start", "SynapseAgent").Run(); err != nil {
			return true, 0, fmt.Errorf("falha ao iniciar serviço SynapseAgent: %w", err)
		}
		return true, 0, nil
	}
	cmd := exec.Command(target, "run", "--config", configPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windowsDetachedProcess | windowsCreateNoWindow}
	if err := cmd.Start(); err != nil {
		return false, 0, fmt.Errorf("falha ao reiniciar agente em modo processo: %w", err)
	}
	pid := uint32(cmd.Process.Pid)
	_ = cmd.Process.Release()
	return false, pid, nil
}

func waitForServiceRunning(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		output, err := exec.Command("sc.exe", "query", "SynapseAgent").CombinedOutput()
		if err == nil && strings.Contains(strings.ToUpper(string(output)), "RUNNING") {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return errors.New("serviço SynapseAgent não permaneceu em execução após atualização")
}

func waitForServiceStopped(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		output, err := exec.Command("sc.exe", "query", "SynapseAgent").CombinedOutput()
		if err != nil || strings.Contains(strings.ToUpper(string(output)), "STOPPED") {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return errors.New("serviço SynapseAgent não encerrou para rollback")
}

func waitForProcessRunning(pid uint32, timeout time.Duration) error {
	if pid == 0 {
		return errors.New("PID do agente reiniciado ausente")
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		process, err := syscall.OpenProcess(syscall.SYNCHRONIZE, false, pid)
		if err != nil {
			return errors.New("processo do agente reiniciado encerrou")
		}
		state, waitErr := syscall.WaitForSingleObject(process, 0)
		_ = syscall.CloseHandle(process)
		if waitErr != nil || state != 258 { // WAIT_TIMEOUT means the process is still running.
			return errors.New("processo do agente reiniciado encerrou")
		}
		time.Sleep(500 * time.Millisecond)
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_TRUNC, 0700)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}
