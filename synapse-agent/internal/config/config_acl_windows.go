//go:build windows

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/windows"
)

// secureConfigPath applies a protected DACL limited to the current service identity,
// LocalSystem, and local Administrators. Directory ACEs are inherited by children.
func secureConfigPath(path string, directory bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing reparse-point/symlink path")
	}
	if directory && !info.IsDir() {
		return fmt.Errorf("expected directory")
	}
	if !directory && !info.Mode().IsRegular() {
		return fmt.Errorf("expected regular file")
	}

	current, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("get current service SID: %w", err)
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return fmt.Errorf("get LocalSystem SID: %w", err)
	}
	adminsSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return fmt.Errorf("get Administrators SID: %w", err)
	}

	permissions := uint32(windows.GENERIC_READ | windows.GENERIC_WRITE | windows.READ_CONTROL)
	inheritance := uint32(0)
	if directory {
		permissions = uint32(windows.GENERIC_ALL)
		inheritance = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
	}
	entries := []windows.EXPLICIT_ACCESS{
		configAccess(current.User.Sid, permissions, inheritance),
		configAccess(systemSID, uint32(windows.GENERIC_ALL), inheritance),
		configAccess(adminsSID, uint32(windows.GENERIC_ALL), inheritance),
	}
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return fmt.Errorf("build config DACL: %w", err)
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(absolute, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, acl, nil); err != nil {
		return fmt.Errorf("apply protected DACL: %w", err)
	}
	// Keep the token SID and ACL backing memory live through the syscall.
	runtime.KeepAlive(current)
	runtime.KeepAlive(systemSID)
	runtime.KeepAlive(adminsSID)
	runtime.KeepAlive(acl)
	return nil
}

func configAccess(sid *windows.SID, permissions, inheritance uint32) windows.EXPLICIT_ACCESS {
	return windows.EXPLICIT_ACCESS{
		AccessPermissions: windows.ACCESS_MASK(permissions),
		AccessMode:        windows.SET_ACCESS,
		Inheritance:       inheritance,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}
}
