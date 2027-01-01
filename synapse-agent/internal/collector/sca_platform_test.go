// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"encoding/json"
	"reflect"
	"testing"

	"synapse-agent/internal/config"
)

func TestLinuxSCAPlatformDetection(t *testing.T) {
	tests := []struct {
		name, release, want string
	}{
		{"Debian 12", "ID=debian\nVERSION_ID=\"12\"\n", "linux:debian:12"},
		{"Debian 13 is not Debian 12", "ID=debian\nVERSION_ID=13\n", "linux:debian:13"},
		{"Ubuntu exact minor", "ID=ubuntu\nVERSION_ID=\"22.04\"\n", "linux:ubuntu:22.04"},
		{"Rocky confirmed by ID", "ID=rocky\nID_LIKE=\"rhel centos\"\nVERSION_ID=9.5\n", "linux:rhel:9"},
		{"derived confirmed by whole ID_LIKE token", "ID=vendorlinux\nID_LIKE=\"rhel\"\nVERSION_ID=9.4\n", "linux:rhel:9"},
		{"substring is not a token", "ID=vendorlinux\nID_LIKE=notrhel\nVERSION_ID=9.4\n", "linux:unknown"},
		{"missing version fails closed", "ID=debian\n", "linux:unknown"},
		{"unknown distro fails closed", "ID=custom\nVERSION_ID=12\n", "linux:unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := linuxSCAPlatform(tt.release); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSCAPlatformScopeMatrix(t *testing.T) {
	for _, tc := range []struct {
		required, actual string
		want             bool
	}{
		{"linux:debian:12", "linux:debian:12", true},
		{"linux:debian:12", "linux:debian:13", false},
		{"linux:debian:12", "linux:ubuntu:22.04", false},
		{"linux:ubuntu:22.04", "linux:ubuntu:24.04", false},
		{"linux:rhel:9", "linux:rhel:9", true},
		{"linux:rhel:9", "linux:rhel:10", false},
		{"windows:10", "windows:10", true},
		{"windows:11:22h2", "windows:11:23h2", false},
		{"windows:10", "linux:debian:12", false},
		{"unsupported", "linux:debian:12", false},
	} {
		if got := scaPlatformMatches(tc.required, tc.actual); got != tc.want {
			t.Errorf("match(%q, %q)=%v; want %v", tc.required, tc.actual, got, tc.want)
		}
	}
}

func TestFilterSCARulesForPlatform(t *testing.T) {
	rules := []config.SCARule{
		{ID: "generic", Profile: "linux-cis-l1"},
		{ID: "specific", Profile: "ssg-debian12-cis-l1", Platforms: []string{"linux:debian:12"}},
		{ID: "untrusted", Profile: "ssg-custom", Platforms: []string{"unsupported"}},
	}
	policy := config.SCAPolicy{OS: "linux", Profiles: []string{"linux-cis-l1", "ssg-debian12-cis-l1", "ssg-custom"}, Rules: rules}
	got, skipped, notApplicable := filterSCARulesForPlatform(policy, "linux:debian:13")
	if notApplicable || len(got) != 1 || got[0].ID != "generic" {
		t.Fatalf("Debian 13 should run only generic rule: rules=%v skipped=%v n/a=%v", got, skipped, notApplicable)
	}
	if !reflect.DeepEqual(skipped, []string{"ssg-custom", "ssg-debian12-cis-l1"}) {
		t.Fatalf("unexpected skipped profiles: %#v", skipped)
	}
	policy.Rules = rules[1:]
	got, skipped, notApplicable = filterSCARulesForPlatform(policy, "linux:debian:13")
	if len(got) != 0 || !notApplicable || len(skipped) != 2 {
		t.Fatalf("mismatched-only policy should report not applicable: rules=%v skipped=%v n/a=%v", got, skipped, notApplicable)
	}
	policy.OS = "windows"
	got, _, notApplicable = filterSCARulesForPlatform(policy, "linux:debian:12")
	if len(got) != 0 || !notApplicable {
		t.Fatalf("OS mismatch must fail closed: rules=%v n/a=%v", got, notApplicable)
	}
}

func TestSCAPolicyAndRunPlatformFieldsRoundTrip(t *testing.T) {
	data := []byte(`{"os":"linux","rules":[{"id":"X","profile":"ssg-debian12-cis-l1","platforms":["linux:debian:12"]}]}`)
	var policy config.SCAPolicy
	if err := json.Unmarshal(data, &policy); err != nil {
		t.Fatal(err)
	}
	if policy.OS != "linux" || len(policy.Rules) != 1 || policy.Rules[0].Profile != "ssg-debian12-cis-l1" || policy.Rules[0].Platforms[0] != "linux:debian:12" {
		t.Fatalf("policy platform metadata not decoded: %+v", policy)
	}
	encoded, err := json.Marshal(config.SCARun{Platform: "linux:debian:12", NotApplicable: true, NotApplicableProfiles: []string{"ssg-debian12-cis-l1"}})
	if err != nil {
		t.Fatal(err)
	}
	var run config.SCARun
	if err := json.Unmarshal(encoded, &run); err != nil {
		t.Fatal(err)
	}
	if run.Platform != "linux:debian:12" || !run.NotApplicable || len(run.NotApplicableProfiles) != 1 {
		t.Fatalf("run metadata not round-tripped: %+v", run)
	}
}
