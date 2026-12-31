// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestNormalizeApplicationInventoryDeterministicAndDeduplicated(t *testing.T) {
	input := []ApplicationInfo{
		{ID: "B", Name: "Beta", Version: "1"},
		{ID: "a", Name: "Alpha", Version: "2"},
		{ID: "A", Name: "alpha", Version: "1"},
		{ID: "", Name: "invalid"},
	}
	got := normalizeApplicationInventory(input)
	if len(got) != 2 || got[0].ID != "a" || got[0].Version != "2" || got[1].ID != "B" {
		t.Fatalf("unexpected normalized inventory: %#v", got)
	}
	reversed := normalizeApplicationInventory([]ApplicationInfo{input[2], input[0], input[1], input[3]})
	one, _ := json.Marshal(got)
	two, _ := json.Marshal(reversed)
	if string(one) != string(two) {
		t.Fatalf("order depends on input: %s != %s", one, two)
	}
}

func TestNormalizeApplicationInventoryBounds(t *testing.T) {
	items := make([]ApplicationInfo, maxApplicationInventory+15)
	for i := range items {
		items[i] = ApplicationInfo{ID: fmt.Sprintf("app-%04d", i), Name: strings.Repeat("n", 400), Version: strings.Repeat("v", 200)}
	}
	got := normalizeApplicationInventory(items)
	if len(got) != maxApplicationInventory {
		t.Fatalf("count=%d, want %d", len(got), maxApplicationInventory)
	}
	for _, item := range got {
		if len(item.Name) > 256 || len(item.Version) > 128 || len(item.ID) > 256 {
			t.Fatalf("field exceeds bound: %#v", item)
		}
	}
}

func TestApplicationPayloadFieldIsOptionalForLegacyPayloads(t *testing.T) {
	var legacy Payload
	if err := json.Unmarshal([]byte(`{"agent_version":"old"}`), &legacy); err != nil {
		t.Fatal(err)
	}
	if legacy.Applications != nil {
		t.Fatalf("legacy payload unexpectedly populated applications: %#v", legacy.Applications)
	}
	encoded, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), `"applications"`) {
		t.Fatalf("empty optional field serialized: %s", encoded)
	}
}
