// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package spool

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"synapse-agent/internal/config"
)

const (
	filePrefix       = "SYNAPSE-TELEMETRY-SPOOL-v1\n"
	maxRecordLen     = 32 << 20
	MaxSpoolBytes    = 256 << 20
	MaxSpoolRecords  = 10000
	DefaultBatchSize = 20
)

var fileMagic = []byte(filePrefix)

var ErrSpoolFull = errors.New("telemetry spool capacity reached; queued data preserved")

// Item is a decrypted, authenticated spool record ready for one signed ingest.
// Filename is an opaque basename and must be passed back unchanged to Ack.
type Item struct {
	ID       string
	Filename string
	Payload  json.RawMessage
}

// Store keeps each telemetry snapshot in a separate AES-GCM protected file.
// The key and files are restricted to the service identity (Unix 0700/0600;
// Windows uses the agent config package's protected DACL).
type Store struct {
	dir string
	key []byte
}

// New opens or creates the spool adjacent to config.json. Existing queued data
// without its key is never discarded or replaced with a new key.
func New(configPath string) (*Store, error) {
	base := filepath.Dir(configPath)
	dir := filepath.Join(base, "telemetry-spool")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create telemetry spool directory: %w", err)
	}
	if err := config.SecurePath(dir, true); err != nil {
		return nil, fmt.Errorf("secure telemetry spool directory: %w", err)
	}
	keyPath := filepath.Join(dir, ".spool-key")
	key, err := os.ReadFile(keyPath)
	if err == nil {
		if len(key) != 32 {
			return nil, errors.New("telemetry spool key has invalid length; queued data was preserved")
		}
		if err := config.SecurePath(keyPath, false); err != nil {
			return nil, fmt.Errorf("secure telemetry spool key: %w", err)
		}
		return &Store{dir: dir, key: key}, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read telemetry spool key: %w", err)
	}
	entries, globErr := filepath.Glob(filepath.Join(dir, "*.spool"))
	if globErr != nil {
		return nil, globErr
	}
	if len(entries) != 0 {
		return nil, errors.New("telemetry spool key is missing while queued data exists; preserving spool for recovery")
	}
	key = make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("generate telemetry spool key: %w", err)
	}
	f, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		key, err = os.ReadFile(keyPath)
		if err != nil || len(key) != 32 {
			return nil, errors.New("concurrent telemetry spool key creation failed")
		}
		return &Store{dir: dir, key: key}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("create telemetry spool key: %w", err)
	}
	if _, err := f.Write(key); err != nil {
		_ = f.Close()
		_ = os.Remove(keyPath)
		return nil, fmt.Errorf("write telemetry spool key: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(keyPath)
		return nil, fmt.Errorf("sync telemetry spool key: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("close telemetry spool key: %w", err)
	}
	if err := config.SecurePath(keyPath, false); err != nil {
		return nil, fmt.Errorf("secure telemetry spool key: %w", err)
	}
	if err := syncDir(dir); err != nil {
		return nil, err
	}
	return &Store{dir: dir, key: key}, nil
}

// Enqueue adds one snapshot before any network attempt. It preserves the
// collector's collected_at verbatim and injects a stable sample_id used by
// the server to safely acknowledge retries after a lost response.
func (s *Store) Enqueue(payload any) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal telemetry snapshot: %w", err)
	}
	if len(raw) > maxRecordLen {
		return "", fmt.Errorf("telemetry snapshot exceeds %d bytes", maxRecordLen)
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil || object == nil {
		return "", errors.New("telemetry snapshot must be a JSON object")
	}
	if len(object["collected_at"]) == 0 || string(object["collected_at"]) == "null" {
		return "", errors.New("telemetry snapshot is missing collected_at")
	}
	idBytes := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, idBytes); err != nil {
		return "", fmt.Errorf("generate telemetry sample id: %w", err)
	}
	id := hex.EncodeToString(idBytes)
	idJSON, _ := json.Marshal(id)
	object["sample_id"] = idJSON
	raw, err = json.Marshal(object)
	if err != nil {
		return "", fmt.Errorf("encode queued telemetry snapshot: %w", err)
	}
	if len(raw) > maxRecordLen {
		return "", fmt.Errorf("telemetry snapshot exceeds %d bytes", maxRecordLen)
	}
	if err := s.checkCapacity(int64(len(raw) + len(fileMagic) + 64)); err != nil {
		return "", err
	}
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := append(append([]byte(nil), fileMagic...), nonce...)
	sealed = gcm.Seal(sealed, nonce, raw, fileMagic)
	name := fmt.Sprintf("%020d-%s.spool", time.Now().UTC().UnixNano(), id)
	finalPath := filepath.Join(s.dir, name)
	f, err := os.CreateTemp(s.dir, ".pending-*.tmp")
	if err != nil {
		return "", fmt.Errorf("create telemetry spool record: %w", err)
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return "", err
	}
	if _, err := f.Write(sealed); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("write telemetry spool record: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("sync telemetry spool record: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, finalPath); err != nil {
		return "", fmt.Errorf("publish telemetry spool record: %w", err)
	}
	if err := syncDir(s.dir); err != nil {
		return "", err
	}
	return name, nil
}

// checkCapacity enforces finite count and on-disk size limits without deleting old data.
func (s *Store) checkCapacity(addBytes int64) error {
	paths, err := filepath.Glob(filepath.Join(s.dir, "*.spool"))
	if err != nil {
		return err
	}
	var total int64
	for _, path := range paths {
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("inspect telemetry spool capacity: %w", err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		total += info.Size()
	}
	if len(paths) >= MaxSpoolRecords || total+addBytes > MaxSpoolBytes {
		return ErrSpoolFull
	}
	return nil
}

// Pending is retained for callers needing a full snapshot. Prefer PendingBatch in cycles.
func (s *Store) Pending() ([]Item, error) { return s.PendingBatch(0) }

// PendingBatch decrypts at most limit records, in durable enqueue order. Invalid
// records are moved intact to a private quarantine so they cannot stall healthy data.
func (s *Store) PendingBatch(limit int) ([]Item, error) {
	paths, err := filepath.Glob(filepath.Join(s.dir, "*.spool"))
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	if limit <= 0 {
		limit = len(paths)
	}
	items := make([]Item, 0, min(limit, len(paths)))
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	for _, path := range paths {
		if len(items) >= limit {
			break
		}
		base := filepath.Base(path)
		info, err := os.Lstat(path)
		if err != nil {
			return nil, fmt.Errorf("stat telemetry spool record: %w", err)
		}
		if !info.Mode().IsRegular() || info.Size() > maxRecordLen+256 {
			if err := s.quarantine(path); err != nil {
				return nil, err
			}
			continue
		}
		sealed, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read telemetry spool record %s: %w", base, err)
		}
		var plain []byte
		headerLen := len(fileMagic)
		if len(sealed) >= headerLen+gcm.NonceSize()+gcm.Overhead() && string(sealed[:headerLen]) == filePrefix {
			nonce := sealed[headerLen : headerLen+gcm.NonceSize()]
			plain, err = gcm.Open(nil, nonce, sealed[headerLen+gcm.NonceSize():], fileMagic)
		}
		valid := err == nil
		var object struct {
			SampleID    string `json:"sample_id"`
			CollectedAt string `json:"collected_at"`
		}
		if valid {
			valid = json.Unmarshal(plain, &object) == nil && len(object.SampleID) == 32 && object.CollectedAt != ""
		}
		if !valid {
			if err := s.quarantine(path); err != nil {
				return nil, err
			}
			continue
		}
		items = append(items, Item{ID: object.SampleID, Filename: base, Payload: json.RawMessage(plain)})
	}
	return items, nil
}

func (s *Store) quarantine(path string) error {
	dir := filepath.Join(s.dir, "quarantine")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create spool quarantine: %w", err)
	}
	if err := config.SecurePath(dir, true); err != nil {
		return fmt.Errorf("secure spool quarantine: %w", err)
	}
	base := filepath.Base(path)
	dest := filepath.Join(dir, base+".corrupt")
	if _, err := os.Lstat(dest); err == nil {
		dest += fmt.Sprintf(".%d", time.Now().UTC().UnixNano())
	}
	if err := os.Rename(path, dest); err != nil {
		return fmt.Errorf("quarantine corrupt telemetry record %s: %w", base, err)
	}
	if err := syncDir(dir); err != nil {
		return err
	}
	return syncDir(s.dir)
}

// Ack removes a record only after its authenticated server response and updated
// local sequence/config have been durably saved.
func (s *Store) Ack(filename string) error {
	if filename == "" || filepath.Base(filename) != filename || !strings.HasSuffix(filename, ".spool") {
		return errors.New("invalid telemetry spool acknowledgement")
	}
	path := filepath.Join(s.dir, filename)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove acknowledged telemetry spool record: %w", err)
	}
	return syncDir(s.dir)
}

func syncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open telemetry spool directory for sync: %w", err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		// Directory fsync is unsupported on some platforms (notably Windows).
		return nil
	}
	return nil
}
