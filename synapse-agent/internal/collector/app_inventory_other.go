// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

//go:build !windows && !darwin

package collector

import "context"

// Applications are collected only on supported Windows/macOS platforms for now.
func collectApplicationInventory(context.Context) []ApplicationInfo { return nil }
