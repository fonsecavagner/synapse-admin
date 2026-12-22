//go:build freebsd || openbsd || netbsd || darwin

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import "embed"

//go:embed builtin_checks/bsd/*
var embeddedPlatformChecksFS embed.FS

const embeddedPlatformDir = "builtin_checks/bsd"
