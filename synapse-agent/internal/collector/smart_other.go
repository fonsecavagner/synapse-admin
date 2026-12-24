// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

//go:build !linux && !windows

package collector

import "context"

// ListBlockDevices: a seleção de discos SMART é suportada em Linux e Windows.
func ListBlockDevices(_ context.Context) []BlockDeviceInfo { return nil }

// CollectSMART devolve um item informativo (não avaliado) para cada disco escolhido.
func CollectSMART(_ context.Context, ids []string) []SmartDiskResult {
	ids = NormalizeSmartDeviceIDs(ids)
	results := make([]SmartDiskResult, 0, len(ids))
	for _, id := range ids {
		results = append(results, SmartDiskResult{ID: id, Name: id, Health: "UNKNOWN",
			Message: "coleta SMART não suportada neste sistema operacional"})
	}
	return results
}
