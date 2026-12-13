//go:build linux

package collector

import "embed"

//go:embed builtin_checks/linux/*
var embeddedPlatformChecksFS embed.FS

const embeddedPlatformDir = "builtin_checks/linux"
