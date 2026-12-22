// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"testing"
	"time"

	"synapse-agent/internal/config"
)

func TestSNMPPollIsLimitedToOncePerMinute(t *testing.T) {
	collector := New()
	start := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	targets := []config.SNMPTarget{{Name: "switch-a", Host: "192.0.2.10", Port: 161, Version: "v2c"}}

	if !collector.snmpPollDue(start, targets) {
		t.Fatal("first SNMP collection must run immediately")
	}
	collector.lastSNMPAt = start
	collector.cachedSNMPTargets = append([]config.SNMPTarget(nil), targets...)

	// The configured agent interval may be 30s; that must not shorten SNMP polling.
	if collector.snmpPollDue(start.Add(30*time.Second), targets) {
		t.Fatal("SNMP should not be polled again after 30 seconds")
	}
	if collector.snmpPollDue(start.Add(59*time.Second), targets) {
		t.Fatal("SNMP should not be polled before one full minute")
	}
	if !collector.snmpPollDue(start.Add(time.Minute), targets) {
		t.Fatal("SNMP should be polled again after one minute")
	}

	changed := []config.SNMPTarget{{Name: "switch-b", Host: "192.0.2.11", Port: 161, Version: "v2c"}}
	if !collector.snmpPollDue(start.Add(10*time.Second), changed) {
		t.Fatal("a changed target set should be polled immediately")
	}
}
