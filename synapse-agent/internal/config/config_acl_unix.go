//go:build !windows

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package config

import (
	"fmt"
	"os"
)

// secureConfigPath enforces owner-only access on POSIX systems and refuses symlinks.
func secureConfigPath(path string, directory bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink")
	}
	if directory && !info.IsDir() {
		return fmt.Errorf("expected directory")
	}
	if !directory && !info.Mode().IsRegular() {
		return fmt.Errorf("expected regular file")
	}
	mode := os.FileMode(0o600)
	if directory {
		mode = 0o700
	}
	return os.Chmod(path, mode)
}
