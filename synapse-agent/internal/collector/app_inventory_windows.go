// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

//go:build windows

package collector

import (
	"context"
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"
)

const uninstallRegistryPath = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`

// collectApplicationInventory reads uninstall metadata only; it does not use WMI,
// Win32_Product, or invoke installers/uninstallers.
func collectApplicationInventory(ctx context.Context) []ApplicationInfo {
	views := []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY}
	items := make([]ApplicationInfo, 0)
	for _, view := range views {
		if ctx.Err() != nil || len(items) >= maxApplicationInventory*2 {
			break
		}
		root, err := registry.OpenKey(registry.LOCAL_MACHINE, uninstallRegistryPath, registry.READ|view)
		if err != nil {
			continue
		}
		names, err := root.ReadSubKeyNames(maxApplicationInventory * 2)
		root.Close()
		if err != nil {
			continue
		}
		for _, keyName := range names {
			if ctx.Err() != nil || len(items) >= maxApplicationInventory*2 {
				break
			}
			keyPath := uninstallRegistryPath + `\` + keyName
			key, err := registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.READ|view)
			if err != nil {
				continue
			}
			name, _, _ := key.GetStringValue("DisplayName")
			version, _, _ := key.GetStringValue("DisplayVersion")
			publisher, _, _ := key.GetStringValue("Publisher")
			key.Close()
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			identity := strings.TrimSpace(publisher) + "|" + strings.TrimSpace(name) + "|" + strings.TrimSpace(version) + "|" + strings.ToLower(keyName)
			items = append(items, ApplicationInfo{ID: fmt.Sprintf("windows:%x", stableApplicationID(identity)), Name: name, Version: version})
		}
	}
	return normalizeApplicationInventory(items)
}
