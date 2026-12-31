// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

//go:build darwin

package collector

import (
	"context"
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// collectApplicationInventory inspects only immediate .app entries in the standard
// application folders; it does not recurse into disks or inspect bundle contents.
func collectApplicationInventory(ctx context.Context) []ApplicationInfo {
	if ctx.Err() != nil {
		return nil
	}
	roots := []string{"/Applications", "/System/Applications"}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		roots = append(roots, filepath.Join(home, "Applications"))
	}
	items := make([]ApplicationInfo, 0)
	for _, root := range roots {
		if ctx.Err() != nil {
			break
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if len(items) >= maxApplicationInventory*2 {
				break
			}
			name := entry.Name()
			if !entry.IsDir() || !strings.HasSuffix(strings.ToLower(name), ".app") {
				continue
			}
			path := filepath.Join(root, name)
			label := strings.TrimSuffix(name, filepath.Ext(name))
			items = append(items, ApplicationInfo{ID: "macos:" + filepath.Clean(path), Name: label, Version: macBundleVersion(filepath.Join(path, "Contents", "Info.plist"))})
		}
	}
	return normalizeApplicationInventory(items)
}

// macBundleVersion reads only the conventional plist metadata file and caps I/O.
func macBundleVersion(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	d := xml.NewDecoder(io.LimitReader(f, 1<<20))
	wantVersion := false
	for {
		tok, err := d.Token()
		if err != nil {
			return ""
		}
		ch, ok := tok.(xml.CharData)
		if !ok {
			continue
		}
		value := strings.TrimSpace(string(ch))
		if wantVersion {
			return value
		}
		if value == "CFBundleShortVersionString" || value == "CFBundleVersion" {
			wantVersion = true
		}
	}
}
