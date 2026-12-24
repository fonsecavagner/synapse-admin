//go:build windows

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import _ "embed"

// O coletor SCA Windows é embutido no binário e executado pelo Windows
// PowerShell 5.1 nativo (presente no Windows 10/11 e Server 2016+). Sem
// módulos externos: usa Registro, serviços, net accounts e, quando disponível,
// os cmdlets nativos do Microsoft Defender e do BitLocker.
//
//go:embed sca_checks/sca_windows.ps1
var scaScriptRaw []byte

const scaScriptName = "sca_windows.ps1"
