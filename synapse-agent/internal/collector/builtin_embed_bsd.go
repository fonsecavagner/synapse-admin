//go:build freebsd || openbsd || netbsd || darwin

package collector

import "embed"

//go:embed builtin_checks/bsd/*
var embeddedPlatformChecksFS embed.FS

const embeddedPlatformDir = "builtin_checks/bsd"
