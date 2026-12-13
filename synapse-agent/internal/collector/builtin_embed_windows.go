//go:build windows

package collector

import "embed"

//go:embed builtin_checks/windows/*
var embeddedPlatformChecksFS embed.FS

const embeddedPlatformDir = "builtin_checks/windows"
