//go:build !windows

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

// Sem efeito fora do Windows (pwsh já usa UTF-8).
const (
	psUtf8Setup  = ""
	psUtf8Prefix = ""
)
