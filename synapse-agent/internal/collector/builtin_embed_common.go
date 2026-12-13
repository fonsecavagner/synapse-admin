package collector

import "embed"

//go:embed builtin_checks/common/*
var embeddedCommonChecksFS embed.FS
