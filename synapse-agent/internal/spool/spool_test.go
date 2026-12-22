// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package spool

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestEnqueuePersistsEncryptedPayloadAndOriginalCollectedAt(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.json")
	store, err := New(configPath)
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{
		"collected_at": "2026-12-17T22:10:11Z",
		"cpu":          map[string]any{"percent": 37.5},
	}
	name, err := store.Enqueue(payload)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := os.ReadFile(filepath.Join(store.dir, name))
	if err != nil {
		t.Fatal(err)
	}
	if string(ciphertext) == "" || string(ciphertext) == "2026-12-17T22:10:11Z" {
		t.Fatal("spool record must contain encrypted data, not the plaintext snapshot")
	}

	// Simulate a process restart: the spool key and the pending record survive.
	reopened, err := New(configPath)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := reopened.Pending()
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 {
		t.Fatalf("got %d pending records; want 1", len(pending))
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(pending[0].Payload, &decoded); err != nil {
		t.Fatal(err)
	}
	var collectedAt, sampleID string
	_ = json.Unmarshal(decoded["collected_at"], &collectedAt)
	_ = json.Unmarshal(decoded["sample_id"], &sampleID)
	if collectedAt != payload["collected_at"] {
		t.Fatalf("collected_at changed: got %q", collectedAt)
	}
	if len(sampleID) != 32 || sampleID != pending[0].ID {
		t.Fatalf("stable sample id missing or malformed: %q", sampleID)
	}
	if err := reopened.Ack(pending[0].Filename); err != nil {
		t.Fatal(err)
	}
	pending, err = reopened.Pending()
	if err != nil || len(pending) != 0 {
		t.Fatalf("ack should remove only the acknowledged item: pending=%d err=%v", len(pending), err)
	}
}

func TestPendingReturnsRecordsInEnqueueOrderAndKeepsAllUntilAck(t *testing.T) {
	store, err := New(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.Enqueue(map[string]any{"collected_at": "2026-12-17T22:10:00Z", "n": 1})
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.Enqueue(map[string]any{"collected_at": "2026-12-17T22:11:00Z", "n": 2})
	if err != nil {
		t.Fatal(err)
	}
	pending, err := store.Pending()
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 2 || pending[0].Filename != first || pending[1].Filename != second {
		t.Fatalf("unexpected pending order: %#v", pending)
	}
	if err := store.Ack(first); err != nil {
		t.Fatal(err)
	}
	pending, err = store.Pending()
	if err != nil || len(pending) != 1 || pending[0].Filename != second {
		t.Fatalf("ack removed the wrong record: pending=%#v err=%v", pending, err)
	}
}

func TestMissingKeyDoesNotDiscardQueuedRecords(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.json")
	store, err := New(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Enqueue(map[string]any{"collected_at": "2026-12-17T22:10:00Z"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(store.dir, ".spool-key")); err != nil {
		t.Fatal(err)
	}
	if _, err := New(configPath); err == nil {
		t.Fatal("missing key with queued data must fail closed")
	}
	entries, err := filepath.Glob(filepath.Join(store.dir, "*.spool"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("queued record was not preserved: entries=%d err=%v", len(entries), err)
	}
}

func TestTamperedRecordFailsClosed(t *testing.T) {
	store, err := New(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	name, err := store.Enqueue(map[string]any{"collected_at": "2026-12-17T22:10:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(store.dir, name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 0x01
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if items, err := store.Pending(); err != nil || len(items) != 0 {
		t.Fatalf("tampered record should be quarantined: items=%d err=%v", len(items), err)
	}
}

func TestCapacityReturnsBackpressureWithoutReplacingRecords(t *testing.T) {
	store, err := New(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Enqueue(map[string]any{"collected_at": "2026-12-17T22:10:00Z"}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxSpoolRecords-1; i++ {
		if err := os.WriteFile(filepath.Join(store.dir, "filler-"+fmt.Sprintf("%05d", i)+".spool"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Enqueue(map[string]any{"collected_at": "2026-12-17T22:11:00Z"}); !errors.Is(err, ErrSpoolFull) {
		t.Fatalf("got %v, want ErrSpoolFull", err)
	}
	paths, _ := filepath.Glob(filepath.Join(store.dir, "*.spool"))
	if len(paths) != MaxSpoolRecords {
		t.Fatalf("records overwritten/changed: got %d", len(paths))
	}
}

func TestPendingBatchIsOrderedAndBounded(t *testing.T) {
	store, err := New(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for i := 0; i < 5; i++ {
		name, err := store.Enqueue(map[string]any{"collected_at": "2026-12-17T22:10:00Z", "n": i})
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	batch, err := store.PendingBatch(2)
	if err != nil {
		t.Fatal(err)
	}
	if len(batch) != 2 || batch[0].Filename != names[0] || batch[1].Filename != names[1] {
		t.Fatalf("unexpected batch: %#v", batch)
	}
	batch, err = store.PendingBatch(2)
	if err != nil || len(batch) != 2 || batch[0].Filename != names[0] {
		t.Fatalf("batch should remain stable until ack: %#v err=%v", batch, err)
	}
}

func TestCorruptRecordQuarantinedAndHealthyRecordsReturned(t *testing.T) {
	store, err := New(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	bad, err := store.Enqueue(map[string]any{"collected_at": "2026-12-17T22:10:00Z", "n": 1})
	if err != nil {
		t.Fatal(err)
	}
	good, err := store.Enqueue(map[string]any{"collected_at": "2026-12-17T22:11:00Z", "n": 2})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(store.dir, bad)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 0x01
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	items, err := store.PendingBatch(20)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Filename != good {
		t.Fatalf("healthy item was blocked: %#v", items)
	}
	q, err := filepath.Glob(filepath.Join(store.dir, "quarantine", bad+".corrupt"))
	if err != nil || len(q) != 1 {
		t.Fatalf("corrupt data not preserved in quarantine: %v %v", q, err)
	}
	info, err := os.Stat(filepath.Join(store.dir, "quarantine"))
	if err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("quarantine is not private: %v %v", info, err)
	}
}
