// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package config

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestNativeChecksSealedAndRestored(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows Save intentionally fails closed without ACL hardening")
	}
	path := filepath.Join(t.TempDir(), "config.json")
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{ServerURL: "https://localhost", AgentUUID: "native-seal-test", KeyGeneration: 1, SessionKeyB64: base64.StdEncoding.EncodeToString(key), ServerNativeChecks: NativeChecks{Backup: []BackupCheckSpec{{Name: "private-backup", Kind: "windows_task", Target: `\Private\Secret Backup`, WarnHours: 26, CritHours: 48}}, Certificates: []CertificateCheckSpec{{Name: "private-cert", Target: "localhost", ServerName: "localhost", WarnDays: 14, CritDays: 7}}, Ping: []PingCheckSpec{{Name: "private-ping", Host: "localhost", Port: 443, Count: 4, TimeoutMS: 2000, WarnLoss: 20, CritLoss: 50, WarnRTTMS: 150, CritRTTMS: 400}}, ServiceLists: []ServiceListCheckSpec{{Name: "private-services", OS: "linux", Services: []string{"ssh.service"}}}}}
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	disk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(disk), "private-backup") || strings.Contains(string(disk), "native_checks") || !strings.Contains(string(disk), "server_native_sealed_b64") {
		t.Fatalf("native policy not sealed: %s", disk)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.ServerNativeChecks.Backup[0].Target != cfg.ServerNativeChecks.Backup[0].Target || len(loaded.ServerNativeChecks.Certificates) != 1 || len(loaded.ServerNativeChecks.Ping) != 1 || len(loaded.ServerNativeChecks.ServiceLists) != 1 {
		t.Fatal("native checks not recovered")
	}
	loaded.ServerNativeChecks = NativeChecks{}
	if err := Save(path, loaded); err != nil {
		t.Fatal(err)
	}
	disk, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(disk), "server_native_sealed_b64") {
		t.Fatal("empty native policy did not clear sealed field")
	}
}
func TestNativeChecksRequireSessionKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows persistence requires ACL support")
	}
	if err := Save(filepath.Join(t.TempDir(), "config.json"), &Config{ServerNativeChecks: NativeChecks{Ping: []PingCheckSpec{{Name: "x", Host: "localhost"}}}}); err == nil {
		t.Fatal("unsealed native policy saved without key")
	}
}
