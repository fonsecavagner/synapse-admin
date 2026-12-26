// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package config

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	agentcrypto "synapse-agent/internal/crypto"
)

const AgentVersion = "1.6.7"

// AllowedIntervals defines the installation-selectable push intervals in seconds:
// 1m (default), 2m, 3m, 5m.
var AllowedIntervals = []int{60, 120, 180, 300}

const DefaultIntervalSeconds = 60

// MIBOIDSpec defines an equipment-specific OID pushed by the server from a MIB profile.
type MIBOIDSpec struct {
	Label   string `json:"label"`
	OID     string `json:"oid"`
	Mode    string `json:"mode,omitempty"` // "get" (default) or "walk"
	Unit    string `json:"unit,omitempty"`
	Profile string `json:"profile,omitempty"`
}

// RemotePluginSpec describes a Synapse agent plugin pushed by the server inside the Ed25519-signed reply.
type RemotePluginSpec struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Filename        string `json:"filename"`
	TargetOS        string `json:"target_os,omitempty"`   // any, linux, windows, darwin
	Interpreter     string `json:"interpreter,omitempty"` // auto, sh, bash, python3, powershell, cmd
	ContentB64      string `json:"content_b64"`
	SHA256          string `json:"sha256"`
	IntervalSeconds int    `json:"interval_seconds,omitempty"`
	TimeoutSeconds  int    `json:"timeout_seconds,omitempty"`
}

// RESTAPIItemSpec maps one JSON Pointer response field to an independent service state.
type RESTAPIItemSpec struct {
	Name        string   `json:"name"`
	JSONPointer string   `json:"json_pointer"`
	Mode        string   `json:"mode"`
	Direction   string   `json:"direction,omitempty"`
	Warn        float64  `json:"warn,omitempty"`
	Crit        float64  `json:"crit,omitempty"`
	Unit        string   `json:"unit,omitempty"`
	OKValues    []string `json:"ok_values,omitempty"`
	WarnValues  []string `json:"warn_values,omitempty"`
	CritValues  []string `json:"crit_values,omitempty"`
}

// RESTAPICheckSpec performs one bounded HTTPS GET and evaluates multiple independent JSON fields.
type RESTAPICheckSpec struct {
	Name           string            `json:"name"`
	Host           string            `json:"host"`
	Port           int               `json:"port"`
	Path           string            `json:"path"`
	TimeoutSeconds int               `json:"timeout_seconds"`
	AllowedHosts   []string          `json:"allowed_hosts"`
	AllowPrivate   bool              `json:"allow_private,omitempty"`
	AuthType       string            `json:"auth_type,omitempty"`
	Username       string            `json:"username,omitempty"`
	Password       string            `json:"password,omitempty"`
	Token          string            `json:"token,omitempty"`
	Items          []RESTAPIItemSpec `json:"items"`
}

// NativeChecks are native, bounded read-only checks delivered by the ingest policy.
type NativeChecks struct {
	Backup       []BackupCheckSpec      `json:"backup"`
	Certificates []CertificateCheckSpec `json:"certificates"`
	Ping         []PingCheckSpec        `json:"ping"`
	ServiceLists []ServiceListCheckSpec `json:"service_lists"`
}

type BackupCheckSpec struct {
	Name      string  `json:"name"`
	Kind      string  `json:"kind"`
	Target    string  `json:"target"`
	Path      string  `json:"path"`
	WarnHours float64 `json:"warn_hours"`
	CritHours float64 `json:"crit_hours"`
	Recursive bool    `json:"recursive,omitempty"`
}

type CertificateCheckSpec struct {
	Name       string  `json:"name"`
	Target     string  `json:"target"`
	ServerName string  `json:"server_name"`
	WarnDays   float64 `json:"warn_days"`
	CritDays   float64 `json:"crit_days"`
}

type PingCheckSpec struct {
	Name      string  `json:"name"`
	Host      string  `json:"host"`
	Port      int     `json:"port"`
	Count     int     `json:"count"`
	TimeoutMS int     `json:"timeout_ms"`
	WarnLoss  float64 `json:"warn_loss"`
	CritLoss  float64 `json:"crit_loss"`
	WarnRTTMS float64 `json:"warn_rtt_ms"`
	CritRTTMS float64 `json:"crit_rtt_ms"`
}

type ServiceListCheckSpec struct {
	Name     string   `json:"name"`
	OS       string   `json:"os"`
	Services []string `json:"services"`
}

// SNMPTarget holds an SNMP v1, v2c or v3 device configuration (both local agent config and server-synced).
type SNMPTarget struct {
	TargetMachineID int               `json:"target_machine_id,omitempty"`
	Name            string            `json:"name"`
	Host            string            `json:"host"`
	Port            int               `json:"port"`
	Version         string            `json:"version"` // v1, v2c, v3
	Community       string            `json:"community,omitempty"`
	V3Username      string            `json:"v3_username,omitempty"`
	V3SecurityLevel string            `json:"v3_security_level,omitempty"` // noAuthNoPriv, authNoPriv, authPriv
	V3AuthProtocol  string            `json:"v3_auth_protocol,omitempty"`  // MD5, SHA, SHA256, SHA512
	V3AuthPassword  string            `json:"v3_auth_password,omitempty"`
	V3PrivProtocol  string            `json:"v3_priv_protocol,omitempty"` // DES, AES, AES192, AES256
	V3PrivPassword  string            `json:"v3_priv_password,omitempty"`
	ExtraOIDs       map[string]string `json:"extra_oids,omitempty"`
	MIBOIDs         []MIBOIDSpec      `json:"mib_oids,omitempty"`
}

// Config is persisted on the monitored host with restricted permissions (0600 on Unix).
type Config struct {
	ServerURL           string `json:"server_url"`
	CACertPath          string `json:"ca_cert_path,omitempty"`
	InsecureSkipVerify  bool   `json:"insecure_skip_verify,omitempty"`
	IntervalSeconds     int    `json:"interval_seconds"`
	AgentUUID           string `json:"agent_uuid,omitempty"`
	KeyGeneration       int    `json:"key_generation,omitempty"`
	KeyFingerprint      string `json:"key_fingerprint,omitempty"`
	AgentX25519PrivB64  string `json:"agent_x25519_priv_b64,omitempty"`
	AgentX25519PubB64   string `json:"agent_x25519_pub_b64,omitempty"`
	AgentEd25519PrivB64 string `json:"agent_ed25519_priv_b64,omitempty"`
	AgentEd25519PubB64  string `json:"agent_ed25519_pub_b64,omitempty"`
	ServerX25519PubB64  string `json:"server_x25519_pub_b64,omitempty"`
	ServerEd25519PubB64 string `json:"server_ed25519_pub_b64,omitempty"`
	SessionKeyB64       string `json:"session_key_b64,omitempty"`
	LastSeq             int64  `json:"last_seq"`
	// LastSuccessAt/LastError/LastErrorAt let "synapse-agent status" explain the
	// last accepted push or the reason the server keeps rejecting telemetry.
	LastSuccessAt         string             `json:"last_success_at,omitempty"`
	LastError             string             `json:"last_error,omitempty"`
	LastErrorAt           string             `json:"last_error_at,omitempty"`
	MonitoredServices     []string           `json:"monitored_services,omitempty"`
	MonitoredProcesses    []string           `json:"monitored_processes,omitempty"`
	SmartDevices          []string           `json:"smart_devices,omitempty"`
	SNMPEnabled           bool               `json:"snmp_enabled"`
	AllowLocalSNMP        bool               `json:"allow_local_snmp,omitempty"`
	LocalSNMPTargets      []SNMPTarget       `json:"local_snmp_targets,omitempty"`
	ServerSNMPTargets     []SNMPTarget       `json:"server_snmp_targets,omitempty"`
	LocalSNMPSealedB64    string             `json:"local_snmp_sealed_b64,omitempty"`
	ServerSNMPSealedB64   string             `json:"server_snmp_sealed_b64,omitempty"`
	PluginsDir            string             `json:"plugins_dir,omitempty"`
	AllowRemotePlugins    bool               `json:"allow_remote_plugins,omitempty"`
	BlockRemotePlugins    bool               `json:"block_remote_plugins,omitempty"`
	ManagedPluginsDir     string             `json:"managed_plugins_dir,omitempty"`
	ServerPlugins         []RemotePluginSpec `json:"server_plugins,omitempty"`
	DisabledPluginNames   []string           `json:"disabled_plugin_names,omitempty"`
	ServerRESTAPIChecks   []RESTAPICheckSpec `json:"-"`
	ServerRESTSealedB64   string             `json:"server_rest_api_sealed_b64,omitempty"`
	ServerNativeChecks    NativeChecks       `json:"-"`
	ServerNativeSealedB64 string             `json:"server_native_sealed_b64,omitempty"`
	// Security Configuration Assessment (SCA): política selada em disco, última
	// execução (enviada na telemetria em "sca") e próximo horário agendado (epoch).
	SCA           *SCAPolicy     `json:"-"`
	SCASealedB64  string         `json:"sca_sealed_b64,omitempty"`
	SCALastRun    *SCARun        `json:"sca_last_run,omitempty"`
	VulnLastRun   *VulnInventory `json:"vuln_last_run,omitempty"`
	VulnNextRunAt int64          `json:"vuln_next_run_at,omitempty"`
	VulnHash      string         `json:"vuln_hash,omitempty"`
	SCANextRunAt  int64          `json:"sca_next_run_at,omitempty"`
	Revoked       bool           `json:"revoked,omitempty"`
	RevokedReason string         `json:"revoked_reason,omitempty"`
}

// DefaultConfigPath returns the standard OS-specific configuration file path.
func DefaultConfigPath() string {
	if env := strings.TrimSpace(os.Getenv("SYNAPSE_AGENT_CONFIG")); env != "" {
		return env
	}
	switch runtime.GOOS {
	case "windows":
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, "SynapseAgent", "config.json")
	case "darwin":
		return "/Library/Application Support/SynapseAgent/config.json"
	default:
		return "/etc/synapse-agent/config.json"
	}
}

// ValidateInterval ensures the interval is one of the allowed options (60, 120, 180, 300).
func ValidateInterval(seconds int) (int, error) {
	if seconds == 0 {
		return DefaultIntervalSeconds, nil
	}
	if !slices.Contains(AllowedIntervals, seconds) {
		return 0, fmt.Errorf("intervalo inválido (%ds): escolha entre 60, 120, 180 ou 300 segundos", seconds)
	}
	return seconds, nil
}

// NormalizeSNMPTarget validates and normalizes a single SNMP target.
func NormalizeSNMPTarget(t SNMPTarget) (SNMPTarget, error) {
	t.Name = strings.TrimSpace(t.Name)
	t.Host = strings.TrimSpace(t.Host)
	if t.Name == "" || t.Host == "" {
		return t, errors.New("nome e host/IP são obrigatórios para o alvo SNMP")
	}
	if t.Port <= 0 || t.Port > 65535 {
		t.Port = 161
	}
	t.Version = strings.ToLower(strings.TrimSpace(t.Version))
	switch t.Version {
	case "v1", "1":
		t.Version = "v1"
	case "v2", "v2c", "2c", "":
		t.Version = "v2c"
	case "v3", "3":
		t.Version = "v3"
	default:
		return t, fmt.Errorf("versão SNMP inválida '%s': use v1, v2c ou v3", t.Version)
	}
	if t.Version == "v1" || t.Version == "v2c" {
		t.Community = strings.TrimSpace(t.Community)
		if t.Community == "" {
			t.Community = "public"
		}
		t.V3Username = ""
		t.V3SecurityLevel = ""
		t.V3AuthProtocol = ""
		t.V3AuthPassword = ""
		t.V3PrivProtocol = ""
		t.V3PrivPassword = ""
	} else {
		t.Community = ""
		t.V3Username = strings.TrimSpace(t.V3Username)
		if t.V3Username == "" {
			return t, errors.New("SNMP v3 exige v3_username")
		}
		t.V3SecurityLevel = strings.TrimSpace(t.V3SecurityLevel)
		switch t.V3SecurityLevel {
		case "", "authPriv":
			t.V3SecurityLevel = "authPriv"
		case "noAuthNoPriv", "authNoPriv":
		default:
			return t, fmt.Errorf("nível de segurança SNMP v3 inválido: %s", t.V3SecurityLevel)
		}
		if t.V3SecurityLevel != "noAuthNoPriv" {
			t.V3AuthProtocol = strings.ToUpper(strings.TrimSpace(t.V3AuthProtocol))
			if t.V3AuthProtocol == "" {
				t.V3AuthProtocol = "SHA256"
			}
			switch t.V3AuthProtocol {
			case "MD5", "SHA", "SHA256", "SHA512":
			default:
				return t, fmt.Errorf("protocolo de autenticação SNMP v3 inválido: %s", t.V3AuthProtocol)
			}
			if strings.TrimSpace(t.V3AuthPassword) == "" {
				return t, errors.New("SNMP v3 com autenticação exige v3_auth_password")
			}
		} else {
			t.V3AuthProtocol = ""
			t.V3AuthPassword = ""
		}
		if t.V3SecurityLevel == "authPriv" {
			t.V3PrivProtocol = strings.ToUpper(strings.TrimSpace(t.V3PrivProtocol))
			if t.V3PrivProtocol == "" {
				t.V3PrivProtocol = "AES"
			}
			switch t.V3PrivProtocol {
			case "DES", "AES", "AES192", "AES256":
			default:
				return t, fmt.Errorf("protocolo de privacidade SNMP v3 inválido: %s", t.V3PrivProtocol)
			}
			if strings.TrimSpace(t.V3PrivPassword) == "" {
				return t, errors.New("SNMP v3 authPriv exige v3_priv_password")
			}
		} else {
			t.V3PrivProtocol = ""
			t.V3PrivPassword = ""
		}
	}
	return t, nil
}

// EffectiveSNMPTargets returns SNMP targets managed centrally by the server web UI.
// Local targets are only merged when AllowLocalSNMP is explicitly enabled (server targets take priority).
func (c *Config) EffectiveSNMPTargets() []SNMPTarget {
	seen := make(map[string]struct{})
	out := make([]SNMPTarget, 0, len(c.LocalSNMPTargets)+len(c.ServerSNMPTargets))
	if c.SNMPEnabled {
		for _, t := range c.ServerSNMPTargets {
			norm, err := NormalizeSNMPTarget(t)
			if err != nil {
				continue
			}
			key := strings.ToLower(norm.Name)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, norm)
		}
	}
	if c.AllowLocalSNMP {
		for _, t := range c.LocalSNMPTargets {
			norm, err := NormalizeSNMPTarget(t)
			if err != nil {
				continue
			}
			key := strings.ToLower(norm.Name)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, norm)
		}
	}
	return out
}

// IsEnrolled reports whether the agent has active asymmetric and session keys saved.
func (c *Config) IsEnrolled() bool {
	return strings.TrimSpace(c.AgentUUID) != "" &&
		c.KeyGeneration > 0 &&
		strings.TrimSpace(c.SessionKeyB64) != "" &&
		strings.TrimSpace(c.AgentEd25519PrivB64) != "" &&
		!c.Revoked
}

// Load reads config from disk.
func Load(path string) (*Config, error) {
	if err := secureConfigPath(path, false); err != nil {
		return nil, fmt.Errorf("falha ao validar/proteger arquivo de configuração %s: %w", path, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("configuração JSON inválida em %s: %w", path, err)
	}
	if cfg.IntervalSeconds == 0 {
		cfg.IntervalSeconds = DefaultIntervalSeconds
	}
	// Decrypt sealed SNMP targets stored at rest when session_key is available.
	if sessKey, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cfg.SessionKeyB64)); err == nil && len(sessKey) == 32 && cfg.AgentUUID != "" {
		if cfg.ServerSNMPSealedB64 != "" {
			if plain, err := agentcrypto.OpenLocalData(sessKey, cfg.AgentUUID, "server_snmp", cfg.ServerSNMPSealedB64); err == nil {
				var targets []SNMPTarget
				if json.Unmarshal(plain, &targets) == nil {
					cfg.ServerSNMPTargets = targets
				}
			}
		}
		if cfg.LocalSNMPSealedB64 != "" {
			if plain, err := agentcrypto.OpenLocalData(sessKey, cfg.AgentUUID, "local_snmp", cfg.LocalSNMPSealedB64); err == nil {
				var targets []SNMPTarget
				if json.Unmarshal(plain, &targets) == nil {
					cfg.LocalSNMPTargets = targets
				}
			}
		}
		if cfg.SCASealedB64 != "" {
			if plain, err := agentcrypto.OpenLocalData(sessKey, cfg.AgentUUID, "sca_policy", cfg.SCASealedB64); err == nil {
				var policy SCAPolicy
				if json.Unmarshal(plain, &policy) == nil && len(policy.Rules) > 0 {
					cfg.SCA = &policy
				}
			}
		}
		if cfg.ServerRESTSealedB64 != "" {
			if plain, err := agentcrypto.OpenLocalData(sessKey, cfg.AgentUUID, "server_rest_api_checks", cfg.ServerRESTSealedB64); err == nil {
				var checks []RESTAPICheckSpec
				if json.Unmarshal(plain, &checks) == nil {
					cfg.ServerRESTAPIChecks = checks
				}
			}
		}
		if cfg.ServerNativeSealedB64 != "" {
			if plain, err := agentcrypto.OpenLocalData(sessKey, cfg.AgentUUID, "server_native_checks", cfg.ServerNativeSealedB64); err == nil {
				if json.Unmarshal(plain, &cfg.ServerNativeChecks) != nil {
					cfg.ServerNativeChecks = NativeChecks{}
				}
			}
		}
	}
	return &cfg, nil
}

// SecurePath applies the same restrictive permissions/ACL used for config.json.
// It is exported for other agent-owned persistent stores such as the telemetry spool.
func SecurePath(path string, directory bool) error {
	return secureConfigPath(path, directory)
}

// localDataSealer is replaceable in package tests to exercise fail-closed persistence.
var localDataSealer = agentcrypto.SealLocalData

// Save writes config atomically with restrictive permissions (0600 on Unix).
func Save(path string, cfg *Config) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("falha ao criar diretório %s: %w", dir, err)
	}
	if err := secureConfigPath(dir, true); err != nil {
		return fmt.Errorf("falha ao proteger diretório de configuração %s: %w", dir, err)
	}
	// Persist SNMP credentials encrypted at rest whenever the agent is enrolled with a session key.
	toDisk := *cfg
	toDisk.SCA = nil
	if sessKey, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cfg.SessionKeyB64)); err == nil && len(sessKey) == 32 && cfg.AgentUUID != "" {
		if len(cfg.ServerSNMPTargets) > 0 {
			plain, err := json.Marshal(cfg.ServerSNMPTargets)
			if err != nil {
				return fmt.Errorf("falha ao serializar alvos SNMP do servidor: %w", err)
			}
			sealed, err := localDataSealer(sessKey, cfg.AgentUUID, "server_snmp", plain)
			if err != nil {
				return fmt.Errorf("falha ao cifrar alvos SNMP do servidor: %w", err)
			}
			toDisk.ServerSNMPSealedB64 = sealed
			toDisk.ServerSNMPTargets = nil
		} else {
			toDisk.ServerSNMPSealedB64 = ""
			toDisk.ServerSNMPTargets = nil
		}
		if len(cfg.LocalSNMPTargets) > 0 {
			plain, err := json.Marshal(cfg.LocalSNMPTargets)
			if err != nil {
				return fmt.Errorf("falha ao serializar alvos SNMP locais: %w", err)
			}
			sealed, err := localDataSealer(sessKey, cfg.AgentUUID, "local_snmp", plain)
			if err != nil {
				return fmt.Errorf("falha ao cifrar alvos SNMP locais: %w", err)
			}
			toDisk.LocalSNMPSealedB64 = sealed
			toDisk.LocalSNMPTargets = nil
		} else {
			toDisk.LocalSNMPSealedB64 = ""
			toDisk.LocalSNMPTargets = nil
		}
		if len(cfg.ServerRESTAPIChecks) > 0 {
			plain, err := json.Marshal(cfg.ServerRESTAPIChecks)
			if err != nil {
				return err
			}
			sealed, err := localDataSealer(sessKey, cfg.AgentUUID, "server_rest_api_checks", plain)
			if err != nil {
				return err
			}
			toDisk.ServerRESTSealedB64 = sealed
		} else {
			toDisk.ServerRESTSealedB64 = ""
		}
		if !nativeChecksEmpty(cfg.ServerNativeChecks) {
			plain, err := json.Marshal(cfg.ServerNativeChecks)
			if err != nil {
				return err
			}
			sealed, err := localDataSealer(sessKey, cfg.AgentUUID, "server_native_checks", plain)
			if err != nil {
				return fmt.Errorf("falha ao cifrar verificações nativas do servidor: %w", err)
			}
			toDisk.ServerNativeSealedB64 = sealed
		} else {
			toDisk.ServerNativeSealedB64 = ""
		}
		if cfg.SCA != nil && len(cfg.SCA.Rules) > 0 {
			plain, err := json.Marshal(cfg.SCA)
			if err != nil {
				return err
			}
			sealed, err := localDataSealer(sessKey, cfg.AgentUUID, "sca_policy", plain)
			if err != nil {
				return fmt.Errorf("falha ao cifrar a política SCA: %w", err)
			}
			toDisk.SCASealedB64 = sealed
		} else {
			toDisk.SCASealedB64 = ""
		}
	} else if len(cfg.ServerRESTAPIChecks) > 0 {
		return errors.New("não é possível persistir credenciais de checks remotos sem a chave de sessão do agente")
	} else if !nativeChecksEmpty(cfg.ServerNativeChecks) {
		return errors.New("não é possível persistir verificações nativas sem a chave de sessão do agente")
	}
	data, err := json.MarshalIndent(&toDisk, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	f, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("falha ao criar arquivo temporário em %s: %w", dir, err)
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := secureConfigPath(tmp, false); err != nil {
		_ = f.Close()
		return fmt.Errorf("falha ao proteger arquivo temporário de configuração %s: %w", tmp, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("falha ao restringir permissões do arquivo temporário %s: %w", tmp, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("falha ao gravar arquivo temporário %s: %w", tmp, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("falha ao sincronizar arquivo temporário %s: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("falha ao fechar arquivo temporário %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("falha ao mover configuração para %s: %w", path, err)
	}
	return nil
}

func nativeChecksEmpty(n NativeChecks) bool {
	return len(n.Backup) == 0 && len(n.Certificates) == 0 && len(n.Ping) == 0 && len(n.ServiceLists) == 0
}
