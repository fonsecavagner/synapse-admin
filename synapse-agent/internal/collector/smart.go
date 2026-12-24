// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"encoding/json"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Limites defensivos da coleta SMART (política vinda do servidor).
const (
	MaxSmartDevices     = 64
	smartCommandTimeout = 20 * time.Second
)

var smartIDPattern = regexp.MustCompile(`^\{?[A-Za-z0-9][A-Za-z0-9._:#-]{0,127}\}?$`)

// ValidSmartDeviceID aceita somente identificadores simples (nunca caminhos),
// evitando que a política do servidor injete argumentos ou caminhos arbitrários.
func ValidSmartDeviceID(id string) bool {
	id = strings.TrimSpace(id)
	return smartIDPattern.MatchString(id)
}

// NormalizeSmartDeviceIDs remove inválidos e duplicados e aplica o limite.
func NormalizeSmartDeviceIDs(ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(ids))
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if !ValidSmartDeviceID(id) {
			continue
		}
		key := strings.ToLower(id)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, id)
		if len(out) >= MaxSmartDevices {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

type smartctlDocument struct {
	SmartStatus struct {
		Passed bool   `json:"passed"`
		String string `json:"string"`
	} `json:"smart_status"`
	Temperature struct {
		Current *float64 `json:"current"`
	} `json:"temperature"`
	AtaSmartAttributes struct {
		Table []struct {
			ID   int    `json:"id"`
			Name string `json:"name"`
			Raw  struct {
				Value *float64 `json:"value"`
				Str   string   `json:"string"`
			} `json:"raw"`
		} `json:"table"`
	} `json:"ata_smart_attributes"`
	NvmeSmartHealthInformationLog struct {
		CriticalWarning *float64 `json:"critical_warning"`
		Temperature     *float64 `json:"temperature"`
		AvailableSpare  *float64 `json:"available_spare"`
		PercentageUsed  *float64 `json:"percentage_used"`
		MediaErrors     *float64 `json:"media_errors"`
		PowerOnHours    *float64 `json:"power_on_hours"`
	} `json:"nvme_smart_health_information_log"`
	PowerOnTime struct {
		Hours *float64 `json:"hours"`
	} `json:"power_on_time"`
	ModelName    string `json:"model_name"`
	ModelFamily  string `json:"model_family"`
	SerialNumber string `json:"serial_number"`
	Smartctl     struct {
		ExitStatus int `json:"exit_status"`
	} `json:"smartctl"`
	Messages []struct {
		String string `json:"string"`
	} `json:"messages"`
}

// firstRawValue devolve o primeiro valor inteiro da coluna RAW (ex.: "38" de "38 (Min/Max ...)").
func firstRawValue(s string) *float64 {
	fields := strings.Fields(strings.TrimSpace(s))
	if len(fields) == 0 {
		return nil
	}
	v, err := strconv.ParseFloat(strings.TrimLeft(fields[0], "+"), 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return nil
	}
	return &v
}

// parseSmartctlJSON converte a saída "smartctl --json" em SmartDiskResult.
func parseSmartctlJSON(id string, raw []byte) (SmartDiskResult, bool) {
	var doc smartctlDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return SmartDiskResult{}, false
	}
	res := SmartDiskResult{ID: id, Name: "/dev/" + id, Health: "UNKNOWN"}
	res.Model = strings.TrimSpace(doc.ModelName)
	if res.Model == "" {
		res.Model = strings.TrimSpace(doc.ModelFamily)
	}
	res.Serial = strings.TrimSpace(doc.SerialNumber)
	res.ExitStatus = doc.Smartctl.ExitStatus

	status := strings.ToUpper(strings.TrimSpace(doc.SmartStatus.String))
	switch {
	case doc.SmartStatus.Passed || strings.Contains(status, "PASSED") || status == "OK":
		res.Health = "PASSED"
	case strings.Contains(status, "FAILED") || doc.Smartctl.ExitStatus&0x18 != 0:
		res.Health = "FAILED"
	}
	if res.TemperatureC == nil && doc.Temperature.Current != nil {
		res.TemperatureC = doc.Temperature.Current
	}
	for _, attr := range doc.AtaSmartAttributes.Table {
		name := strings.ToLower(attr.Name)
		value := attr.Raw.Value
		if value == nil {
			value = firstRawValue(attr.Raw.Str)
		}
		if value == nil {
			continue
		}
		switch {
		case attr.ID == 5 || strings.Contains(name, "reallocated_sector"):
			res.ReallocatedSectors = value
		case attr.ID == 197 || strings.Contains(name, "current_pending"):
			res.PendingSectors = value
		case attr.ID == 198 || strings.Contains(name, "offline_uncorrectable"):
			res.Uncorrectable = value
		case attr.ID == 9 || strings.Contains(name, "power_on_hours"):
			res.PowerOnHours = value
		case attr.ID == 194 || attr.ID == 190 || strings.Contains(name, "temperature") && res.TemperatureC == nil:
			if res.TemperatureC == nil && *value > 0 && *value < 150 {
				res.TemperatureC = value
			}
		}
	}
	nv := doc.NvmeSmartHealthInformationLog
	if nv.Temperature != nil && res.TemperatureC == nil {
		kelvin := *nv.Temperature
		if kelvin > 200 { // NVMe informa em kelvin
			c := kelvin - 273.15
			res.TemperatureC = &c
		} else if kelvin > 0 {
			res.TemperatureC = nv.Temperature
		}
	}
	if nv.CriticalWarning != nil {
		res.CriticalWarning = nv.CriticalWarning
	}
	if nv.PercentageUsed != nil {
		res.WearPercent = nv.PercentageUsed
	}
	if nv.PowerOnHours != nil {
		res.PowerOnHours = nv.PowerOnHours
	} else if doc.PowerOnTime.Hours != nil {
		res.PowerOnHours = doc.PowerOnTime.Hours
	}
	var messages []string
	for _, msg := range doc.Messages {
		if text := strings.TrimSpace(msg.String); text != "" {
			messages = append(messages, text)
		}
		if len(messages) >= 2 {
			break
		}
	}
	res.Message = strings.Join(messages, " · ")
	return res, true
}

// parseSmartctlText é a reserva para smartctl antigo (sem --json).
func parseSmartctlText(id, output string) SmartDiskResult {
	res := SmartDiskResult{ID: id, Name: "/dev/" + id, Health: "UNKNOWN"}
	lower := strings.ToLower(output)
	switch {
	case strings.Contains(lower, "overall-health self-assessment test result: passed"),
		strings.Contains(lower, "overall-health self-assessment test result: ok"):
		res.Health = "PASSED"
	case strings.Contains(lower, "overall-health self-assessment test result: failed"):
		res.Health = "FAILED"
	}
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		switch {
		case strings.HasPrefix(line, "Serial Number:"):
			res.Serial = strings.TrimSpace(strings.TrimPrefix(line, "Serial Number:"))
			continue
		case strings.HasPrefix(line, "Model Family:"):
			res.Model = strings.TrimSpace(strings.TrimPrefix(line, "Model Family:"))
			continue
		case strings.HasPrefix(line, "Device Model:"):
			res.Model = strings.TrimSpace(strings.TrimPrefix(line, "Device Model:"))
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 || len(fields[0]) != 3 {
			continue
		}
		switch fields[1] {
		case "Temperature_Celsius", "Temperature_Internal", "Airflow_Temperature_Cel", "Drive_Temperature":
			if v := firstRawValue(fields[len(fields)-1]); v != nil && *v > 0 && *v < 150 && res.TemperatureC == nil {
				res.TemperatureC = v
			}
		case "Reallocated_Sector_Ct":
			res.ReallocatedSectors = firstRawValue(fields[len(fields)-1])
		case "Current_Pending_Sector":
			res.PendingSectors = firstRawValue(fields[len(fields)-1])
		case "Offline_Uncorrectable":
			res.Uncorrectable = firstRawValue(fields[len(fields)-1])
		case "Power_On_Hours":
			res.PowerOnHours = firstRawValue(fields[len(fields)-1])
		}
	}
	if res.Health == "PASSED" {
		res.Available = true
	}
	return res
}

func smartResultMessage(res SmartDiskResult, execErr error, exitStatus int) string {
	if execErr != nil {
		return "smartctl não respondeu: " + execErr.Error()
	}
	parts := []string{"smartctl exit=" + strconv.Itoa(exitStatus)}
	if res.Message != "" {
		parts = append(parts, res.Message)
	}
	if exitStatus&0x02 != 0 {
		parts = append(parts, "sem acesso ao dispositivo (o agente precisa de root/CAP_SYS_RAWIO; NVMe pode exigir CAP_SYS_ADMIN)")
	}
	if exitStatus&0x04 != 0 {
		parts = append(parts, "SMART indisponível ou desligado no firmware")
	}
	return strings.Join(parts, " · ")
}

func humanGiB(size uint64) string {
	const gib = 1024 * 1024 * 1024
	if size == 0 {
		return "?"
	}
	v := float64(size) / float64(gib)
	if v >= 1000 {
		return strconv.FormatFloat(v/1024, 'f', 1, 64) + " TiB"
	}
	return strconv.FormatFloat(v, 'f', 1, 64) + " GiB"
}
