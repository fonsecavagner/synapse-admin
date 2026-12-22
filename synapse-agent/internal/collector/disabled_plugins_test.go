// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import "testing"

func TestFilterDisabledPluginResults(t *testing.T) {
	results := []PluginResult{
		{Name: "Synapse: Docker Containers", Status: "WARN"},
		{Name: "Synapse: NTP / Clock Sync", Status: "OK"},
		{Name: "Custom Check", Status: "OK"},
	}
	got := filterDisabledPluginResults(results, []string{" synapse: docker containers "})
	if len(got) != 2 {
		t.Fatalf("expected two enabled plugin results, got %d: %#v", len(got), got)
	}
	if got[0].Name != "Synapse: NTP / Clock Sync" || got[1].Name != "Custom Check" {
		t.Fatalf("unexpected filtered results: %#v", got)
	}
}

func TestFilterDisabledPluginResultsNoPolicyPreservesResults(t *testing.T) {
	results := []PluginResult{{Name: "Synapse: Docker Containers", Status: "WARN"}}
	got := filterDisabledPluginResults(results, nil)
	if len(got) != 1 || got[0].Name != results[0].Name {
		t.Fatalf("empty disable policy must preserve result set: %#v", got)
	}
}
