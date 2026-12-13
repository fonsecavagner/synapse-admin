package config

import (
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateInterval(t *testing.T) {
	if got, err := ValidateInterval(0); err != nil || got != 60 {
		t.Fatalf("padrão esperado 60, obteve %d (%v)", got, err)
	}
	for _, okVal := range []int{30, 60, 120, 180, 300} {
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
