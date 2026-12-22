//go:build windows

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"fmt"
	"os/exec"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var pluginJobs sync.Map // map[int]windows.Handle, keyed by child PID

// configurePluginProcess is a no-op until Start, when the process handle exists.
func configurePluginProcess(cmd *exec.Cmd) {}

func attachPluginJob(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return fmt.Errorf("plugin process was not started")
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS | windows.JOB_OBJECT_LIMIT_JOB_MEMORY
	info.BasicLimitInformation.ActiveProcessLimit = 32
	info.JobMemoryLimit = 512 << 20
	if _, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return err
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		windows.CloseHandle(job)
		return err
	}
	defer windows.CloseHandle(h)
	if err = windows.AssignProcessToJobObject(job, h); err != nil {
		windows.CloseHandle(job)
		return err
	}
	pluginJobs.Store(cmd.Process.Pid, job)
	return nil
}

func terminatePluginProcessTree(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	if value, ok := pluginJobs.LoadAndDelete(cmd.Process.Pid); ok {
		job := value.(windows.Handle)
		defer windows.CloseHandle(job)
		// Closing a KILL_ON_JOB_CLOSE job terminates the process and all descendants.
		return windows.CloseHandle(job)
	}
	// If Job Objects are unavailable (for example, nested-job restrictions), at
	// least terminate the direct child. No external taskkill process is launched.
	return cmd.Process.Kill()
}
