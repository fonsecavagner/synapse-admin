//go:build linux

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

func stripVolatileNftValues(value any) {
	switch node := value.(type) {
	case map[string]any:
		for key := range node {
			if key == "handle" || key == "packets" || key == "bytes" {
				delete(node, key)
			} else {
				stripVolatileNftValues(node[key])
			}
		}
	case []any:
		for _, child := range node {
			stripVolatileNftValues(child)
		}
	}
}
func stableFirewallRules(raw string) string {
	var value any
	if json.Unmarshal([]byte(raw), &value) == nil {
		stripVolatileNftValues(value)
		if normalized, err := json.Marshal(value); err == nil {
			return string(normalized)
		}
	}
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	for i := range lines {
		lines[i] = strings.TrimSpace(lines[i])
	}
	return strings.Join(lines, "\n")
}
func linuxFirewallFingerprint(ctx context.Context) (string, bool) {
	if raw, ok, err := nativeCommand(ctx, time.Second, "nft", "-j", "list", "ruleset"); ok && err == nil && strings.TrimSpace(raw) != "" {
		return "nft:" + stableFirewallRules(raw), true
	}
	parts := make([]string, 0, 2)
	for _, tool := range []string{"iptables", "ip6tables"} {
		if raw, ok, err := nativeCommand(ctx, time.Second, tool, "-S"); ok && err == nil && strings.TrimSpace(raw) != "" {
			parts = append(parts, tool+":"+stableFirewallRules(raw))
		}
	}
	if len(parts) == 0 {
		return "", false
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:]), true
}
