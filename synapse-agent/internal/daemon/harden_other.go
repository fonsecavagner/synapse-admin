//go:build !linux && !windows

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package daemon

// HardenInstalledService is a no-op on this platform; Linux and Windows have
// their own hardened implementations.
func HardenInstalledService(_ string) error { return nil }
