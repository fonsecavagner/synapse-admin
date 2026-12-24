//go:build windows

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package daemon

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ServiceDACL restricts control of the SynapseAgent service to LocalSystem and
// local Administrators. Interactive users, the service SID (SU) and Everyone
// lose even query/read rights, so a compromised low-privilege account cannot
// stop, reconfigure or start the agent service.
//
//	SY: QUERY_CONFIG, QUERY_STATUS, ENUMERATE_DEPENDENTS, START, STOP,
//	    PAUSE_CONTINUE, INTERROGATE, USER_DEFINED_CONTROL, READ_CONTROL
//	BA: same as above plus CHANGE_CONFIG, DELETE, WRITE_DAC, WRITE_OWNER
const ServiceDACL = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)"

var procSetServiceObjectSecurity = windows.NewLazySystemDLL("advapi32.dll").NewProc("SetServiceObjectSecurity")

func setServiceObjectSecurity(h windows.Handle, info windows.SECURITY_INFORMATION, sd *windows.SECURITY_DESCRIPTOR) error {
	r1, _, err := procSetServiceObjectSecurity.Call(uintptr(h), uintptr(info), uintptr(unsafe.Pointer(sd)))
	if r1 == 0 {
		if err == windows.Errno(0) {
			err = windows.ERROR_ACCESS_DENIED
		}
		return err
	}
	return nil
}

// HardenInstalledService applies least-privilege settings to the installed
// SynapseAgent service. It must run elevated (the installer requires admin).
// Every step is idempotent so upgrades re-apply it safely.
func HardenInstalledService(_ string) error {
	name, err := windows.UTF16PtrFromString(ServiceName)
	if err != nil {
		return err
	}
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return fmt.Errorf("não foi possível abrir o gerenciador de serviços: %w", err)
	}
	defer windows.CloseServiceHandle(scm)
	svc, err := windows.OpenService(scm, name, windows.WRITE_DAC|windows.SERVICE_CHANGE_CONFIG|windows.SERVICE_START)
	if err != nil {
		return fmt.Errorf("não foi possível abrir o serviço %s: %w", ServiceName, err)
	}
	defer windows.CloseServiceHandle(svc)

	// 1) DACL restrita (somente SYSTEM e Administradores).
	sd, err := windows.SecurityDescriptorFromString(ServiceDACL)
	if err != nil {
		return fmt.Errorf("SDDL inválido: %w", err)
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if err := setServiceObjectSecurity(svc, info, sd); err != nil {
		return fmt.Errorf("falha ao aplicar DACL restrita ao serviço: %w", err)
	}

	// 2) Início automático atrasado: reduz a janela de ataque na inicialização.
	delayed := uint32(1)
	if err := windows.ChangeServiceConfig2(svc, windows.SERVICE_CONFIG_DELAYED_AUTO_START_INFO, (*byte)(unsafe.Pointer(&delayed))); err != nil {
		return fmt.Errorf("falha ao definir início automático atrasado: %w", err)
	}

	// 3) Recuperação automática após falha (60 s, 2 min e 5 min; contador em 1 dia).
	actions := []windows.SC_ACTION{
		{Type: windows.SC_ACTION_RESTART, Delay: 60_000},
		{Type: windows.SC_ACTION_RESTART, Delay: 120_000},
		{Type: windows.SC_ACTION_RESTART, Delay: 300_000},
	}
	fail := windows.SERVICE_FAILURE_ACTIONS{
		ResetPeriod:  86400,
		ActionsCount: uint32(len(actions)),
		Actions:      &actions[0],
	}
	if err := windows.ChangeServiceConfig2(svc, windows.SERVICE_CONFIG_FAILURE_ACTIONS, (*byte)(unsafe.Pointer(&fail))); err != nil {
		return fmt.Errorf("falha ao definir ações de recuperação: %w", err)
	}
	return nil
}
