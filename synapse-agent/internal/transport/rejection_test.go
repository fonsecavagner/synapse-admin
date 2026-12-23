// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package transport

import (
	"errors"
	"testing"
)

func TestParseIngestRejectionReplay(t *testing.T) {
	rej := parseIngestRejection([]byte(`{"error":"replay_detected","server_last_seq":4973}`))
	if rej.Error != "replay_detected" || !rej.HasServerLastSeq || rej.ServerLastSeq != 4973 {
		t.Fatalf("unexpected rejection: %+v", rej)
	}
}

func TestParseIngestRejectionClock(t *testing.T) {
	rej := parseIngestRejection([]byte(`{"error":"timestamp_out_of_window","server_time":1766000000,"agent_time":1766010000,"tolerance_seconds":300}`))
	if !rej.HasServerTime || rej.ServerTime != 1766000000 || rej.ToleranceSeconds != 300 {
		t.Fatalf("unexpected rejection: %+v", rej)
	}
	err := &ClockSkewError{OffsetSeconds: 10000, ToleranceSeconds: 300}
	var skew *ClockSkewError
	if !errors.As(err, &skew) || skew.OffsetSeconds != 10000 {
		t.Fatalf("clock skew error not detected: %v", err)
	}
}

func TestParseIngestRejectionPlainBody(t *testing.T) {
	rej := parseIngestRejection([]byte(`{"error":"Agente desconhecido."}`))
	if rej.Error != "Agente desconhecido." || rej.HasServerLastSeq || rej.HasServerTime {
		t.Fatalf("unexpected rejection: %+v", rej)
	}
}
