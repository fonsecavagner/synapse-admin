//go:build windows

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

// O PowerShell 5.1 grava a saída redirecionada na página de código OEM do console
// (cp850/cp437). Sem forçar UTF-8, nomes com acento chegam inválidos ao servidor.
const (
	psUtf8Setup  = "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)"
	psUtf8Prefix = psUtf8Setup + "; "
)
