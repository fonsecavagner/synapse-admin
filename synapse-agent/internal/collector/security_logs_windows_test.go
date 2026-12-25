// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"strings"
	"testing"
)

func TestSecurityLogsUnavailableIncludesSanitizedReason(t *testing.T) {
	res := securityLogsUnavailableWithReason("Attempted to perform\nan | unauthorized operation.", 5, 20, 1, 5, 1, 10)
	if res.Status != "UNKNOWN" {
		t.Fatalf("estado inesperado: %s", res.Status)
	}
	if !strings.Contains(res.Summary, "— Attempted to perform an unauthorized operation.") || strings.Contains(res.Summary, "|") {
		t.Fatalf("motivo não sanitizado: %q", res.Summary)
	}
	long := securityLogsUnavailableWithReason(strings.Repeat("x", 500), 5, 20, 1, 5, 1, 10)
	if len([]rune(long.Summary)) > len("Logs de segurança indisponíveis: falha de leitura ou permissão")+3+200 {
		t.Fatalf("motivo longo não foi limitado: %d", len([]rune(long.Summary)))
	}
	if securityLogsUnavailable(5, 20, 1, 5, 1, 10).Summary != "Logs de segurança indisponíveis: falha de leitura ou permissão" {
		t.Fatal("mensagem sem motivo mudou")
	}
}
