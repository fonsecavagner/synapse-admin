// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import "synapse-agent/internal/config"

// Payload is the complete telemetry snapshot serialized to JSON and encrypted before push.
type Payload struct {
	AgentVersion     string                `json:"agent_version"`
	OS               string                `json:"os"`
	Arch             string                `json:"arch"`
	CollectedAt      string                `json:"collected_at"`
	UptimeSeconds    uint64                `json:"uptime_seconds"`
	CPU              CPUMetrics            `json:"cpu"`
	Memory           MemoryMetrics         `json:"memory"`
	Disks            []DiskMetric          `json:"disks"`
	Network          NetworkMetrics        `json:"network"`
	TCPConnections   TCPMetrics            `json:"tcp_connections"`
	Services         []ServiceMetric       `json:"services"`
	Processes        ProcessMetrics        `json:"processes"`
	Hardware         *HardwareInfo         `json:"hardware,omitempty"`
	SNMPResults      []SNMPResult          `json:"snmp_results,omitempty"`
	LocalPlugins     []PluginResult        `json:"local_plugins,omitempty"`
	Applications     []ApplicationInfo     `json:"applications,omitempty"`
	Vuln             *config.VulnInventory `json:"vuln,omitempty"`
	CollectorMetrics *CollectorMetrics     `json:"collector_metrics,omitempty"`
	// SCA: última execução do Security Configuration Assessment (campo próprio,
	// fora do limite de plugins locais).
	SCA *config.SCARun `json:"sca,omitempty"`
	// Capacidade explícita: o agente filtra perfis versionados por plataforma local.
	SCASupportsPlatformScope bool `json:"sca_platform_scope,omitempty"`
	// Discos físicos (lista para a tela de seleção do SMART) e resultados SMART
	// dos discos escolhidos pelo administrador (política "smart_devices").
	BlockDevices []BlockDeviceInfo `json:"block_devices,omitempty"`
	SmartDisks   []SmartDiskResult `json:"smart,omitempty"`
}

// BlockDeviceInfo describes one physical disk (no partitions) for SMART selection.
type BlockDeviceInfo struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Model      string `json:"model"`
	Serial     string `json:"serial"`
	SizeBytes  uint64 `json:"size_bytes"`
	Rotational bool   `json:"rotational"`
	Removable  bool   `json:"removable"`
	Type       string `json:"type"`
	Supported  bool   `json:"smart_supported"`
}

// SmartDiskResult is the read-only SMART summary of one selected disk.
type SmartDiskResult struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	Model              string   `json:"model"`
	Serial             string   `json:"serial"`
	Health             string   `json:"health"`
	ExitStatus         int      `json:"exit_status"`
	TemperatureC       *float64 `json:"temperature_c,omitempty"`
	ReallocatedSectors *float64 `json:"reallocated_sectors,omitempty"`
	PendingSectors     *float64 `json:"pending_sectors,omitempty"`
	Uncorrectable      *float64 `json:"uncorrectable_sectors,omitempty"`
	WearPercent        *float64 `json:"wear_percent,omitempty"`
	PowerOnHours       *float64 `json:"power_on_hours,omitempty"`
	CriticalWarning    *float64 `json:"critical_warning,omitempty"`
	Available          bool     `json:"available"`
	Message            string   `json:"message"`
	CheckedAt          string   `json:"checked_at"`
}

type CollectorMetrics struct {
	Goroutines int   `json:"goroutines,omitempty"`
	NumChecks  int   `json:"num_checks,omitempty"`
	DurationMs int64 `json:"duration_ms,omitempty"`
}

type CPUMetrics struct {
	Percent float64 `json:"percent"`
	Load1m  float64 `json:"load_1m"`
	Load5m  float64 `json:"load_5m"`
	Load15m float64 `json:"load_15m"`
	Cores   int     `json:"cores"`
}

type MemoryMetrics struct {
	Percent     float64 `json:"percent"`
	UsedBytes   uint64  `json:"used_bytes"`
	TotalBytes  uint64  `json:"total_bytes"`
	SwapPercent float64 `json:"swap_percent"`
	SwapUsed    uint64  `json:"swap_used_bytes"`
	SwapTotal   uint64  `json:"swap_total_bytes"`
}

type DiskMetric struct {
	Device     string  `json:"device"`
	Mountpoint string  `json:"mountpoint"`
	Fstype     string  `json:"fstype"`
	TotalBytes uint64  `json:"total_bytes"`
	UsedBytes  uint64  `json:"used_bytes"`
	Percent    float64 `json:"percent"`
}

type NetworkMetrics struct {
	RxBytesPerSec float64      `json:"rx_bytes_per_sec"`
	TxBytesPerSec float64      `json:"tx_bytes_per_sec"`
	RxBytesTotal  uint64       `json:"rx_bytes_total"`
	TxBytesTotal  uint64       `json:"tx_bytes_total"`
	Interfaces    []NetIfStats `json:"interfaces,omitempty"`
}

type NetIfStats struct {
	Name      string `json:"name"`
	BytesRecv uint64 `json:"bytes_recv"`
	BytesSent uint64 `json:"bytes_sent"`
	Errin     uint64 `json:"errin"`
	Errout    uint64 `json:"errout"`
}

type TCPMetrics struct {
	Established int `json:"established"`
	Listen      int `json:"listen"`
	TimeWait    int `json:"time_wait"`
	CloseWait   int `json:"close_wait"`
	Total       int `json:"total"`
}

type ServiceMetric struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name,omitempty"`
	Status      string `json:"status"` // running, stopped, failed, unknown
	StartType   string `json:"start_type,omitempty"`
	Category    string `json:"category,omitempty"`
	Known       bool   `json:"known,omitempty"`
}

type ProcessEntry struct {
	PID        int32   `json:"pid"`
	Name       string  `json:"name"`
	CPUPercent float64 `json:"cpu_percent"`
	MemPercent float32 `json:"mem_percent"`
	RSSBytes   uint64  `json:"rss_bytes"`
}

type ProcessMetrics struct {
	TotalCount   int            `json:"total_count"`
	TopCPU       []ProcessEntry `json:"top_cpu"`
	TopMemory    []ProcessEntry `json:"top_memory"`
	RunningNames []string       `json:"running_names,omitempty"`
}

type HardwareInfo struct {
	Hostname             string             `json:"hostname"`
	Manufacturer         string             `json:"manufacturer"`
	Model                string             `json:"model"`
	SerialNumber         string             `json:"serial_number"`
	BIOSVersion          string             `json:"bios_version"`
	CPUModel             string             `json:"cpu_model"`
	CPUCores             int                `json:"cpu_cores"`
	CPUThreads           int                `json:"cpu_threads"`
	Architecture         string             `json:"architecture"`
	RAMTotalBytes        uint64             `json:"ram_total_bytes"`
	OSName               string             `json:"os_name"`
	OSVersion            string             `json:"os_version"`
	KernelVersion        string             `json:"kernel_version"`
	VirtualizationSystem string             `json:"virtualization_system"`
	VirtualizationRole   string             `json:"virtualization_role"`
	Disks                []HardwareDiskInfo `json:"disks"`
	NICs                 []HardwareNICInfo  `json:"nics"`
}

type HardwareDiskInfo struct {
	Device     string `json:"device"`
	Mountpoint string `json:"mountpoint"`
	Fstype     string `json:"fstype"`
	TotalBytes uint64 `json:"total_bytes"`
}

type HardwareNICInfo struct {
	Name      string   `json:"name"`
	MAC       string   `json:"mac"`
	Addresses []string `json:"addresses"`
	MTU       int      `json:"mtu"`
}

type SNMPInterface struct {
	Index          int    `json:"index"`
	Name           string `json:"name"`
	OperStatus     string `json:"oper_status"`
	SpeedMbps      uint64 `json:"speed_mbps"`
	InOctets       uint64 `json:"in_octets"`
	OutOctets      uint64 `json:"out_octets"`
	InCounterBits  int    `json:"in_counter_bits,omitempty"`
	OutCounterBits int    `json:"out_counter_bits,omitempty"`
}

type SNMPResult struct {
	TargetMachineID  int             `json:"target_machine_id,omitempty"`
	Name             string          `json:"name"`
	Host             string          `json:"host"`
	Version          string          `json:"version"`
	Status           string          `json:"status"` // OK, WARN, CRIT
	Error            string          `json:"error,omitempty"`
	SysName          string          `json:"sys_name,omitempty"`
	SysDescr         string          `json:"sys_descr,omitempty"`
	SysUptimeSeconds uint64          `json:"sys_uptime_seconds"`
	CPUPercent       *float64        `json:"cpu_percent,omitempty"`
	RAMPercent       *float64        `json:"ram_percent,omitempty"`
	Interfaces       []SNMPInterface `json:"interfaces,omitempty"`
	ExtraOIDs        map[string]any  `json:"extra_oids,omitempty"`
}

type PluginMetric struct {
	Name  string   `json:"name"`
	Value float64  `json:"value"`
	Unit  string   `json:"unit,omitempty"`
	Warn  *float64 `json:"warn,omitempty"`
	Crit  *float64 `json:"crit,omitempty"`
	Min   *float64 `json:"min,omitempty"`
	Max   *float64 `json:"max,omitempty"`
	// Dir indica a direção dos limiares: "min" (alerta quando o valor fica ABAIXO do
	// limiar, como espaço livre em disco) ou "max" (alerta quando fica ACIMA, como uso
	// de CPU). Vazio = inferido pelos próprios limiares.
	Dir string `json:"dir,omitempty"`
}

// Direções de limiar aceitas em PluginMetric.Dir.
const (
	MetricDirMin = "min"
	MetricDirMax = "max"
)

type PluginResult struct {
	Name     string         `json:"name"`
	Status   string         `json:"status"` // OK, WARN, CRIT
	Summary  string         `json:"summary"`
	Source   string         `json:"source,omitempty"` // builtin_synapse, local, remote
	PluginID string         `json:"plugin_id,omitempty"`
	Metrics  []PluginMetric `json:"metrics,omitempty"`
}
