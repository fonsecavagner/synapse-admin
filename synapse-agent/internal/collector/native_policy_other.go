//go:build !linux

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import "context"

func linuxFirewallFingerprint(context.Context) (string, bool) { return "", false }
