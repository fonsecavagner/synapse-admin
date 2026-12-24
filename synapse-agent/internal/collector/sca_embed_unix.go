//go:build !windows

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import _ "embed"

// O coletor SCA é embutido no binário: nenhuma dependência de download ou de
// arquivos extras no host. Depende apenas de /bin/sh e utilitários POSIX
// presentes por padrão (sh, awk, grep, sed, find, stat, tr, cut, sort, printf).
//
//go:embed sca_checks/sca_unix.sh
var scaScriptRaw []byte

const scaScriptName = "sca_unix.sh"
