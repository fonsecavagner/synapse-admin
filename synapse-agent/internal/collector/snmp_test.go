// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"testing"

	"github.com/gosnmp/gosnmp"
)

func TestPDUValuePreservesCounter64AsUnsigned(t *testing.T) {
	want := uint64(1<<63) + 1
	got, ok := pduValue(gosnmp.SnmpPDU{Type: gosnmp.Counter64, Value: want}).(uint64)
	if !ok {
		t.Fatalf("Counter64 should be returned as uint64, got %T", pduValue(gosnmp.SnmpPDU{Type: gosnmp.Counter64, Value: want}))
	}
	if got != want {
		t.Fatalf("Counter64 changed during conversion: got %d want %d", got, want)
	}
}
