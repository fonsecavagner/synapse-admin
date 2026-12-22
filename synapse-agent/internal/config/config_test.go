// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package config

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestValidateInterval(t *testing.T) {
	if got, err := ValidateInterval(0); err != nil || got != 60 {
		t.Fatalf("padrão esperado 60, obteve %d (%v)", got, err)
	}
	for _, okVal := range []int{60, 120, 180, 300} {
		if got, err := ValidateInterval(okVal); err != nil || got != okVal {
			t.Fatalf("intervalo válido %d rejeitado: %v", okVal, err)
		}
	}
	if _, err := ValidateInterval(45); err == nil {
		t.Fatalf("intervalo inválido 45 deveria falhar")
	}
}

func TestSNMPNormalizationAndServerPriority(t *testing.T) {
	v2, err := NormalizeSNMPTarget(SNMPTarget{
		Name:      "Switch Core",
		Host:      "10.0.0.1",
		Version:   "v2c",
		Community: "public",
	})
	if err != nil || v2.Port != 161 {
		t.Fatalf("falha em v2c: %+v (%v)", v2, err)
	}

	v3, err := NormalizeSNMPTarget(SNMPTarget{
		Name:            "Firewall Matriz",
		Host:            "10.0.0.254",
		Version:         "v3",
		V3Username:      "synapse_ro",
		V3SecurityLevel: "authPriv",
		V3AuthProtocol:  "SHA256",
		V3AuthPassword:  "authSecret123",
		V3PrivProtocol:  "AES",
		V3PrivPassword:  "privSecret123",
		MIBOIDs: []MIBOIDSpec{
			{Label: "cpu_fg", OID: ".1.3.6.1.4.1.12356.101.4.1.3.0", Mode: "get", Unit: "%"},
		},
	})
	if err != nil || len(v3.MIBOIDs) != 1 {
		t.Fatalf("falha em v3: %+v (%v)", v3, err)
	}

	if _, err := NormalizeSNMPTarget(SNMPTarget{
		Name:    "V3 Incompleto",
		Host:    "10.0.0.2",
		Version: "v3",
	}); err == nil {
		t.Fatalf("SNMP v3 sem usuário deveria falhar")
	}

	cfg := &Config{
		ServerURL:         "https://127.0.0.1:8502",
		IntervalSeconds:   60,
		SNMPEnabled:       true,
		AllowLocalSNMP:    true,
		LocalSNMPTargets:  []SNMPTarget{v2, {Name: "Local Extra", Host: "10.0.0.5", Version: "v2c", Community: "loc"}},
		ServerSNMPTargets: []SNMPTarget{{Name: "Switch Core", Host: "10.0.0.99", Version: "v2c", Community: "srv"}, v3},
	}
	merged := cfg.EffectiveSNMPTargets()
	if len(merged) != 3 {
		t.Fatalf("esperava 3 alvos mesclados com AllowLocalSNMP=true, obteve %d", len(merged))
	}
	if merged[0].Host != "10.0.0.99" {
		t.Fatalf("alvo centralizado do servidor deveria ter precedência no conflito de nome, obteve %s", merged[0].Host)
	}

	tmp := filepath.Join(t.TempDir(), "config.json")
	if err := Save(tmp, cfg); err != nil {
		t.Fatalf("Save falhou: %v", err)
	}
	loaded, err := Load(tmp)
	if err != nil || len(loaded.ServerSNMPTargets) != 2 {
		t.Fatalf("Load falhou: %+v (%v)", loaded, err)
	}
}

func TestSNMPCredentialsSealedAtRestInConfigFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows Save intentionally fails closed without ACL hardening support")
	}
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	sess := make([]byte, 32)
	if _, err := rand.Read(sess); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{
		ServerURL:     "https://127.0.0.1:8502",
		AgentUUID:     "agent-seal-test-001",
		KeyGeneration: 1,
		SessionKeyB64: base64.StdEncoding.EncodeToString(sess),
		SNMPEnabled:   true,
		ServerSNMPTargets: []SNMPTarget{
			{
				TargetMachineID: 42,
				Name:            "Switch Core",
				Host:            "192.168.10.254",
				Port:            161,
				Version:         "v3",
				V3Username:      "netadmin",
				V3SecurityLevel: "authPriv",
				V3AuthProtocol:  "SHA256",
				V3AuthPassword:  "SuperSecretAuthPass99!",
				V3PrivProtocol:  "AES256",
				V3PrivPassword:  "SuperSecretPrivPass88!",
			},
		},
		LocalSNMPTargets: []SNMPTarget{
			{
				Name:      "Local Only Switch",
				Host:      "10.0.0.2",
				Version:   "v2c",
				Community: "SecretLocalComm77!",
			},
		},
	}
	if err := Save(cfgPath, cfg); err != nil {
		t.Fatalf("Save falhou: %v", err)
	}
	rawDisk, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	diskStr := string(rawDisk)
	for _, secret := range []string{"SuperSecretAuthPass99!", "SuperSecretPrivPass88!", "SecretLocalComm77!"} {
		if strings.Contains(diskStr, secret) {
			t.Fatalf("segredo SNMP vazou em texto plano no config.json: %s", secret)
		}
	}
	if !strings.Contains(diskStr, "server_snmp_sealed_b64") {
		t.Fatalf("blob cifrado server_snmp_sealed_b64 ausente no disco")
	}

	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load falhou: %v", err)
	}
	if len(loaded.ServerSNMPTargets) != 1 || loaded.ServerSNMPTargets[0].V3PrivPassword != "SuperSecretPrivPass88!" {
		t.Fatalf("falha ao decifrar ServerSNMPTargets: %+v", loaded.ServerSNMPTargets)
	}
	if loaded.ServerSNMPTargets[0].TargetMachineID != 42 {
		t.Fatalf("TargetMachineID não preservado: %+v", loaded.ServerSNMPTargets[0])
	}
	eff := loaded.EffectiveSNMPTargets()
	if len(eff) != 1 || eff[0].Name != "Switch Core" {
		t.Fatalf("EffectiveSNMPTargets deveria priorizar apenas servidor por padrão: %+v", eff)
	}
	loaded.AllowLocalSNMP = true
	eff2 := loaded.EffectiveSNMPTargets()
	if len(eff2) != 2 {
		t.Fatalf("EffectiveSNMPTargets com AllowLocalSNMP=true deveria retornar 2 alvos, obteve %d", len(eff2))
	}
}

func TestSaveRestrictsUnixConfigPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not applicable on Windows")
	}
	path := filepath.Join(t.TempDir(), "nested", "config.json")
	if err := Save(path, &Config{ServerURL: "https://example.invalid"}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("config mode = %04o, want 0600", got)
	}
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if got := dirInfo.Mode().Perm(); got != 0o700 {
		t.Fatalf("config directory mode = %04o, want 0700", got)
	}
}

func TestRESTAPICredentialsSealedAtRestInConfigFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows Save intentionally fails closed without ACL hardening support")
	}
	path := filepath.Join(t.TempDir(), "config.json")
	sessionKey := make([]byte, 32)
	if _, err := rand.Read(sessionKey); err != nil {
		t.Fatal(err)
	}
	const secret = "rest-api-test-secret-not-for-disk"
	cfg := &Config{
		ServerURL: "https://127.0.0.1:8502", AgentUUID: "rest-seal-test-001",
		KeyGeneration: 1, SessionKeyB64: base64.StdEncoding.EncodeToString(sessionKey),
		ServerRESTAPIChecks: []RESTAPICheckSpec{{
			Name: "Health API", Host: "api.example.net", Port: 443, Path: "/health",
			TimeoutSeconds: 5, AllowedHosts: []string{"api.example.net"}, AuthType: "bearer", Token: secret,
			Items: []RESTAPIItemSpec{{Name: "Status", JSONPointer: "/status", Mode: "state", OKValues: []string{"ready"}, WarnValues: []string{"degraded"}, CritValues: []string{"down"}}},
		}},
	}
	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save falhou: %v", err)
	}
	disk, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(disk), secret) || strings.Contains(string(disk), `"server_rest_api_checks"`) {
		t.Fatal("credencial ou política REST em plaintext no config.json")
	}
	if !strings.Contains(string(disk), "server_rest_api_sealed_b64") {
		t.Fatal("blob REST cifrado ausente")
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load falhou: %v", err)
	}
	if len(loaded.ServerRESTAPIChecks) != 1 || loaded.ServerRESTAPIChecks[0].Token != secret {
		t.Fatalf("política REST não recuperada após decifragem: %+v", loaded.ServerRESTAPIChecks)
	}
	loaded.ServerRESTAPIChecks = nil
	if err := Save(path, loaded); err != nil {
		t.Fatalf("limpeza da política REST falhou: %v", err)
	}
	disk, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(disk), "server_rest_api_sealed_b64") {
		t.Fatal("blob REST não foi removido")
	}
}

func TestSaveRefusesWindowsWithoutACLHardening(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-only behavior")
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := Save(path, &Config{}); err == nil {
		t.Fatal("Save succeeded without enforcing Windows ACLs")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("config unexpectedly created: %v", err)
	}
}

func TestSaveDoesNotWritePlaintextSNMPTargetWhenSealingFails(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows ACL behavior")
	}
	for _, server := range []bool{true, false} {
		path := filepath.Join(t.TempDir(), "config.json")
		before := []byte("prior config remains intact\n")
		if err := os.WriteFile(path, before, 0o600); err != nil {
			t.Fatal(err)
		}
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			t.Fatal(err)
		}
		cfg := &Config{AgentUUID: "seal-failure-test", SessionKeyB64: base64.StdEncoding.EncodeToString(key)}
		target := SNMPTarget{Name: "test", Host: "192.0.2.10", Version: "v2c", Community: "must-not-hit-disk"}
		if server {
			cfg.ServerSNMPTargets = []SNMPTarget{target}
		} else {
			cfg.LocalSNMPTargets = []SNMPTarget{target}
		}
		originalSealer := localDataSealer
		localDataSealer = func([]byte, string, string, []byte) (string, error) { return "", errors.New("forced sealing failure") }
		err := Save(path, cfg)
		localDataSealer = originalSealer
		if err == nil {
			t.Fatal("Save succeeded despite sealing failure")
		}
		after, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if string(after) != string(before) {
			t.Fatalf("config changed after sealing failure: %q", after)
		}
	}
}
