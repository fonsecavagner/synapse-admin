// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package main

import "strings"

// isServiceAlreadyExists reconhece a recusa de instalar um serviço que já existe
// (kardianos/service no Windows: "service X already exists"; systemd: "... already exists").
// Na renegociação o serviço já instalado continua válido: o config.json novo está
// em disco e o serviço aponta para o mesmo binário, então a instalação é idempotente.
func isServiceAlreadyExists(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "already exists") || strings.Contains(msg, "já existe")
}
