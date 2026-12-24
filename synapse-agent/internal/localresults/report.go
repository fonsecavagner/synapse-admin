// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package localresults

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"synapse-agent/internal/collector"
	"synapse-agent/internal/config"
	agentcrypto "synapse-agent/internal/crypto"
)

const (
	CurrentVersion       = 2
	sealedFileVersion    = 1
	maxReportBytes       = 32 << 20
	maxSealedReportBytes = 44 << 20
	maxResultCount       = 10000
	localReportPurpose   = "local_check_results"
)

// Report contains the latest complete collector snapshot plus normalized rows
// for convenient terminal output. The snapshot covers system metrics, services,
// processes, hardware, SNMP, built-in/local/remote plugins and REST API probes.
type Report struct {
	Version     int               `json:"version"`
	CollectedAt string            `json:"collected_at"`
	Items       []Result          `json:"items"`
	Telemetry   collector.Payload `json:"telemetry"`
}

// Result is a normalized local view of one monitored item.
type Result struct {
	Type       string                   `json:"type"`
	Name       string                   `json:"name"`
	Protocol   string                   `json:"protocol,omitempty"`
	Status     string                   `json:"status"`
	Detail     string                   `json:"detail,omitempty"`
	Source     string                   `json:"source,omitempty"`
	PluginID   string                   `json:"plugin_id,omitempty"`
	DurationMs int64                    `json:"duration_ms,omitempty"`
	Metrics    []collector.PluginMetric `json:"metrics,omitempty"`
}

type sealedEnvelope struct {
	Version    int    `json:"version"`
	Ciphertext string `json:"ciphertext_b64"`
}

// Path returns the encrypted local report path adjacent to the agent config.
func Path(configPath string) string { return configPath + ".check-results.json" }

// Save stores the complete latest collector snapshot, encrypted and authenticated
// with the agent's existing local AES-GCM key and restricted filesystem access.
func Save(configPath string, payload collector.Payload, cfg *config.Config) error {
	if cfg == nil || strings.TrimSpace(cfg.AgentUUID) == "" {
		return errors.New("agent identity is required to save local check results")
	}
	key, err := sessionKey(cfg)
	if err != nil {
		return err
	}
	report := Report{
		Version:     CurrentVersion,
		CollectedAt: strings.TrimSpace(payload.CollectedAt),
		Telemetry:   payload,
	}
	if report.CollectedAt == "" {
		return errors.New("telemetry snapshot is missing collected_at")
	}
	report.Items = buildItems(payload)
	if len(report.Items) > maxResultCount {
		return fmt.Errorf("local monitored items exceed limit (%d)", maxResultCount)
	}
	plain, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal local check results: %w", err)
	}
	if len(plain) == 0 || len(plain) > maxReportBytes {
		return fmt.Errorf("local report size is invalid (maximum %d bytes)", maxReportBytes)
	}
	ciphertext, err := agentcrypto.SealLocalData(key, cfg.AgentUUID, localReportPurpose, plain)
	if err != nil {
		return fmt.Errorf("encrypt local check results: %w", err)
	}
	sealed, err := json.MarshalIndent(sealedEnvelope{Version: sealedFileVersion, Ciphertext: ciphertext}, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal encrypted local check results: %w", err)
	}
	sealed = append(sealed, '\n')
	if len(sealed) > maxSealedReportBytes {
		return fmt.Errorf("encrypted local report exceeds %d bytes", maxSealedReportBytes)
	}
	return writeRestrictedAtomic(Path(configPath), sealed)
}

// Load reads, decrypts and validates the latest full local monitoring report.
func Load(configPath string) (Report, error) {
	path := Path(configPath)
	info, err := os.Lstat(path)
	if err != nil {
		return Report{}, err
	}
	if !info.Mode().IsRegular() {
		return Report{}, errors.New("local check report is not a regular file")
	}
	if info.Size() < 1 || info.Size() > maxSealedReportBytes {
		return Report{}, fmt.Errorf("encrypted local report size is invalid (maximum %d bytes)", maxSealedReportBytes)
	}
	if err := config.SecurePath(path, false); err != nil {
		return Report{}, fmt.Errorf("secure local check report: %w", err)
	}
	f, err := os.Open(path)
	if err != nil {
		return Report{}, err
	}
	sealedBytes, readErr := io.ReadAll(io.LimitReader(f, maxSealedReportBytes+1))
	_ = f.Close()
	if readErr != nil {
		return Report{}, fmt.Errorf("read local check report: %w", readErr)
	}
	if len(sealedBytes) > maxSealedReportBytes {
		return Report{}, fmt.Errorf("encrypted local report exceeds %d bytes", maxSealedReportBytes)
	}
	var envelope sealedEnvelope
	if err := json.Unmarshal(sealedBytes, &envelope); err != nil {
		return Report{}, fmt.Errorf("encrypted local report envelope is invalid: %w", err)
	}
	if envelope.Version != sealedFileVersion || strings.TrimSpace(envelope.Ciphertext) == "" {
		return Report{}, errors.New("encrypted local report has an unsupported version or is empty")
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		return Report{}, fmt.Errorf("load agent configuration to decrypt local results: %w", err)
	}
	if strings.TrimSpace(cfg.AgentUUID) == "" {
		return Report{}, errors.New("agent identity is unavailable to decrypt local results")
	}
	key, err := sessionKey(cfg)
	if err != nil {
		return Report{}, err
	}
	plain, err := agentcrypto.OpenLocalData(key, cfg.AgentUUID, localReportPurpose, envelope.Ciphertext)
	if err != nil {
		return Report{}, fmt.Errorf("local report authentication/decryption failed: %w", err)
	}
	if len(plain) == 0 || len(plain) > maxReportBytes {
		return Report{}, fmt.Errorf("decrypted local report size is invalid (maximum %d bytes)", maxReportBytes)
	}
	var report Report
	if err := json.Unmarshal(plain, &report); err != nil {
		return Report{}, fmt.Errorf("local check report JSON is invalid: %w", err)
	}
	if err := validateReport(report); err != nil {
		return Report{}, err
	}
	return report, nil
}

func sessionKey(cfg *config.Config) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cfg.SessionKeyB64))
	if err != nil || len(key) != 32 {
		return nil, errors.New("valid agent session key is required to protect local check results")
	}
	return key, nil
}

func buildItems(p collector.Payload) []Result {
	items := make([]Result, 0, len(p.LocalPlugins)+len(p.SNMPResults)+len(p.Services)+len(p.Disks)+len(p.Network.Interfaces)+24)
	for _, r := range p.LocalPlugins {
		items = append(items, Result{Type: "plugin", Name: r.Name, Status: r.Status, Detail: r.Summary, Source: r.Source, PluginID: r.PluginID, Metrics: r.Metrics})
	}
	for _, r := range p.SNMPResults {
		detail := r.Error
		if detail == "" {
			detail = fmt.Sprintf("sysName=%s; uptime=%ds; interfaces=%d", r.SysName, r.SysUptimeSeconds, len(r.Interfaces))
		}
		items = append(items, Result{Type: "snmp", Name: r.Name, Protocol: r.Version, Status: r.Status, Detail: detail})
	}
	for _, r := range p.Services {
		name := strings.TrimSpace(r.DisplayName)
		if name == "" {
			name = r.Name
		}
		items = append(items, Result{Type: "service", Name: name, Protocol: r.Category, Status: r.Status, Detail: r.StartType})
	}
	for _, r := range p.Disks {
		items = append(items, Result{Type: "disk", Name: r.Mountpoint, Protocol: r.Fstype, Status: "INFO", Detail: fmt.Sprintf("device=%s; used=%.2f%%; used_bytes=%d; total_bytes=%d", r.Device, r.Percent, r.UsedBytes, r.TotalBytes)})
	}
	items = append(items, Result{Type: "system", Name: "CPU", Status: "INFO", Detail: fmt.Sprintf("usage=%.2f%%; cores=%d; load1=%.2f; load5=%.2f; load15=%.2f", p.CPU.Percent, p.CPU.Cores, p.CPU.Load1m, p.CPU.Load5m, p.CPU.Load15m)})
	items = append(items, Result{Type: "system", Name: "Memória", Status: "INFO", Detail: fmt.Sprintf("usage=%.2f%%; used_bytes=%d; total_bytes=%d; swap=%.2f%%", p.Memory.Percent, p.Memory.UsedBytes, p.Memory.TotalBytes, p.Memory.SwapPercent)})
	items = append(items, Result{Type: "system", Name: "Rede", Status: "INFO", Detail: fmt.Sprintf("rx=%.2f bytes/s; tx=%.2f bytes/s; interfaces=%d", p.Network.RxBytesPerSec, p.Network.TxBytesPerSec, len(p.Network.Interfaces))})
	for _, r := range p.Network.Interfaces {
		items = append(items, Result{Type: "interface", Name: r.Name, Status: "INFO", Detail: fmt.Sprintf("rx_total=%d; tx_total=%d; errin=%d; errout=%d", r.BytesRecv, r.BytesSent, r.Errin, r.Errout)})
	}
	items = append(items, Result{Type: "system", Name: "Conexões TCP", Status: "INFO", Detail: fmt.Sprintf("total=%d; established=%d; listen=%d; time_wait=%d; close_wait=%d", p.TCPConnections.Total, p.TCPConnections.Established, p.TCPConnections.Listen, p.TCPConnections.TimeWait, p.TCPConnections.CloseWait)})
	items = append(items, Result{Type: "system", Name: "Processos", Status: "INFO", Detail: fmt.Sprintf("total=%d", p.Processes.TotalCount)})
	for _, r := range p.Processes.TopCPU {
		items = append(items, Result{Type: "process", Name: r.Name, Protocol: "top_cpu", Status: "INFO", Detail: fmt.Sprintf("pid=%d; cpu=%.2f%%; memory=%.2f%%; rss_bytes=%d", r.PID, r.CPUPercent, r.MemPercent, r.RSSBytes)})
	}
	for _, r := range p.Processes.TopMemory {
		items = append(items, Result{Type: "process", Name: r.Name, Protocol: "top_memory", Status: "INFO", Detail: fmt.Sprintf("pid=%d; cpu=%.2f%%; memory=%.2f%%; rss_bytes=%d", r.PID, r.CPUPercent, r.MemPercent, r.RSSBytes)})
	}
	items = append(items, Result{Type: "system", Name: "Uptime", Status: "INFO", Detail: fmt.Sprintf("%d seconds", p.UptimeSeconds)})
	if p.CollectorMetrics != nil {
		items = append(items, Result{Type: "system", Name: "Coletor", Status: "INFO", Detail: fmt.Sprintf("checks=%d; duration=%d ms; goroutines=%d", p.CollectorMetrics.NumChecks, p.CollectorMetrics.DurationMs, p.CollectorMetrics.Goroutines)})
	}
	if p.SCA != nil {
		ok, warn, crit, unk := 0, 0, 0, 0
		for _, r := range p.SCA.Results {
			switch r.Status {
			case "OK":
				ok++
			case "WARN":
				warn++
			case "CRIT":
				crit++
			default:
				unk++
			}
		}
		items = append(items, Result{Type: "system", Name: "SCA (avaliação de segurança)", Status: "INFO",
			Detail: fmt.Sprintf("perfil=%s; geral=%s; avaliado_em=%s; duração=%d ms; ok=%d; warn=%d; crit=%d; desconhecido=%d",
				p.SCA.Profile, p.SCA.Overall, p.SCA.EvaluatedAt, p.SCA.DurationMs, ok, warn, crit, unk)})
		for _, r := range p.SCA.Results {
			items = append(items, Result{Type: "sca", Name: r.Name, Status: r.Status, Source: p.SCA.Profile, PluginID: r.ID, Detail: r.Summary})
		}
	}
	return items
}

func validateReport(report Report) error {
	if report.Version != CurrentVersion {
		return fmt.Errorf("unsupported local check report version %d", report.Version)
	}
	if strings.TrimSpace(report.CollectedAt) == "" || report.Telemetry.CollectedAt != report.CollectedAt {
		return errors.New("local report has invalid or inconsistent collection timestamp")
	}
	if len(report.Items) > maxResultCount {
		return fmt.Errorf("local report contains too many monitored items (maximum %d)", maxResultCount)
	}
	for i, item := range report.Items {
		if strings.TrimSpace(item.Type) == "" || strings.TrimSpace(item.Name) == "" || strings.TrimSpace(item.Status) == "" {
			return fmt.Errorf("local report item %d is missing type, name or status", i+1)
		}
		if item.DurationMs < 0 {
			return fmt.Errorf("local report item %d has an invalid duration", i+1)
		}
	}
	return nil
}

func writeRestrictedAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create local check report directory: %w", err)
	}
	if err := config.SecurePath(dir, true); err != nil {
		return fmt.Errorf("secure local check report directory: %w", err)
	}
	f, err := os.CreateTemp(dir, ".check-results-*.tmp")
	if err != nil {
		return fmt.Errorf("create local check report temporary file: %w", err)
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := config.SecurePath(tmp, false); err != nil {
		_ = f.Close()
		return fmt.Errorf("secure local check report temporary file: %w", err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("restrict local check report permissions: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write local check report: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync local check report: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close local check report: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("replace local check report: %w", err)
	}
	return nil
}
