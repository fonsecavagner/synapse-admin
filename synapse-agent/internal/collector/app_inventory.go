// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"unicode/utf8"
)

const maxApplicationInventory = 500

// ApplicationInfo is informational inventory only; it is not a package/CVE claim.
type ApplicationInfo struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// normalizeApplicationInventory bounds fields and output size, removes duplicates by
// stable identity (case-insensitive), and sorts output for reproducible payloads.
func normalizeApplicationInventory(items []ApplicationInfo) []ApplicationInfo {
	byID := make(map[string]ApplicationInfo)
	for _, item := range items {
		item.ID = cleanApplicationField(item.ID, 256)
		item.Name = cleanApplicationField(item.Name, 256)
		item.Version = cleanApplicationField(item.Version, 128)
		if item.ID == "" || item.Name == "" {
			continue
		}
		key := strings.ToLower(item.ID)
		if prev, ok := byID[key]; ok {
			// Stable tie-break when equivalent identity is reported more than once.
			if applicationRecordLess(item, prev) {
				byID[key] = item
			}
		} else {
			byID[key] = item
		}
	}
	out := make([]ApplicationInfo, 0, len(byID))
	for _, item := range byID {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		if strings.ToLower(out[i].ID) != strings.ToLower(out[j].ID) {
			return strings.ToLower(out[i].ID) < strings.ToLower(out[j].ID)
		}
		return applicationRecordLess(out[i], out[j])
	})
	if len(out) > maxApplicationInventory {
		out = out[:maxApplicationInventory]
	}
	return out
}

func cleanApplicationField(s string, limit int) string {
	s = strings.TrimSpace(strings.ToValidUTF8(s, ""))
	if len(s) > limit {
		// Avoid returning an invalid UTF-8 suffix.
		s = s[:limit]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return s
}

func applicationRecordLess(a, b ApplicationInfo) bool {
	if strings.ToLower(a.Name) != strings.ToLower(b.Name) {
		return strings.ToLower(a.Name) < strings.ToLower(b.Name)
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	return a.Version < b.Version
}

func stableApplicationID(value string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(value))))
	return hex.EncodeToString(sum[:16])
}
