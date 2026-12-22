//go:build unix

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRunScriptWithTimeoutKillsDescendant(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh unavailable")
	}
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "child.pid")
	script := filepath.Join(dir, "plugin.sh")
	body := "#!/bin/sh\nsleep 30 &\necho $! > \"" + pidFile + "\"\nwait\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	_, err := runScriptWithTimeout(context.Background(), script, "sh", 250*time.Millisecond)
	if err == nil {
		t.Fatal("expected plugin timeout")
	}
	if time.Since(started) > 4*time.Second {
		t.Fatalf("timeout cleanup took too long: %s", time.Since(started))
	}
	pidBytes, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("child did not start: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(pidBytes)))
	if err != nil {
		t.Fatalf("invalid child pid: %q", pidBytes)
	}
	// A killed orphan can remain briefly as a zombie until its system reaper
	// adopts it; treat zombies as terminated on Linux.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !processIsRunning(pid) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("descendant process %d is still running after plugin timeout", pid)
}

func processIsRunning(pid int) bool {
	if runtime.GOOS == "linux" {
		if stat, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat")); err == nil {
			fields := strings.Fields(string(stat))
			if len(fields) > 2 && fields[2] == "Z" {
				return false
			}
		}
	}
	process, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return process.Signal(os.Signal(syscall.Signal(0))) == nil
}
