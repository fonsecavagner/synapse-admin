//go:build windows

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"strings"
	"time"
	"unicode/utf16"

	"synapse-agent/internal/config"
)

type windowsTaskInfo struct {
	LastRunTime    string `json:"LastRunTime"`
	LastTaskResult int64  `json:"LastTaskResult"`
}
type windowsVeeamInfo struct {
	Result  string `json:"Result"`
	EndTime string `json:"EndTime"`
}

func windowsNativeOutput(raw string) string {
	if strings.HasPrefix(raw, "\ufeff") {
		return strings.TrimPrefix(raw, "\ufeff")
	}
	if strings.Contains(raw, "\x00") {
		words := make([]uint16, 0, len(raw)/2)
		for i := 0; i+1 < len(raw); i += 2 {
			words = append(words, binary.LittleEndian.Uint16([]byte{raw[i], raw[i+1]}))
		}
		return strings.TrimPrefix(string(utf16.Decode(words)), "\ufeff")
	}
	return raw
}
func backupNative(ctx context.Context, s config.BackupCheckSpec) PluginResult {
	name := nativeName(s.Name, "Synapse: Backup: ")
	if s.Kind == "systemd_unit" || s.Kind == "path" {
		return nativeResult(name, "UNKNOWN", "Tipo de backup não suportado neste SO")
	}
	var last time.Time
	var success bool
	if s.Kind == "veeam" {
		script := "(Get-VeeamSessionReport -Last -BackupJob '" + windowsTaskJSON(s.Target) + "' | Select Result,EndTime) | ConvertTo-Json -Compress"
		raw, ok, err := nativeCommand(ctx, 5*time.Second, "powershell", "-NoProfile", "-NonInteractive", "-Command", psUtf8Prefix+script)
		if !ok {
			return nativeResult(name, "UNKNOWN", "PowerShell indisponível para Veeam")
		}
		if err != nil {
			return nativeResult(name, "UNKNOWN", "Relatório Veeam indisponível")
		}
		var report windowsVeeamInfo
		if json.Unmarshal([]byte(windowsNativeOutput(raw)), &report) != nil {
			return nativeResult(name, "UNKNOWN", "Relatório Veeam inválido")
		}
		success = strings.EqualFold(strings.TrimSpace(report.Result), "success")
		last, _ = nativeParseTime(report.EndTime)
	} else if s.Kind == "windows_task" {
		raw, ok, err := nativeCommand(ctx, 3*time.Second, "schtasks", "/Query", "/TN", s.Target, "/XML", "ONE")
		if !ok {
			return nativeResult(name, "UNKNOWN", "schtasks indisponível")
		}
		if err != nil {
			script := "$t=Get-ScheduledTaskInfo -TaskName '" + windowsTaskJSON(s.Target) + "';$t|Select-Object LastRunTime,LastTaskResult|ConvertTo-Json -Compress"
			raw, ok, err = nativeCommand(ctx, 4*time.Second, "powershell", "-NoProfile", "-NonInteractive", "-Command", psUtf8Prefix+script)
			if !ok || err != nil {
				return nativeResult(name, "UNKNOWN", "Tarefa de backup não encontrada ou indisponível")
			}
			var report windowsTaskInfo
			if json.Unmarshal([]byte(windowsNativeOutput(raw)), &report) != nil {
				return nativeResult(name, "UNKNOWN", "Tarefa de backup sem horário disponível")
			}
			success = report.LastTaskResult == 0
			last, _ = nativeParseTime(report.LastRunTime)
		} else {
			var task struct {
				LastRunTime    string `xml:"LastRunTime"`
				LastTaskResult int64  `xml:"LastTaskResult"`
			}
			if xml.Unmarshal([]byte(windowsNativeOutput(raw)), &task) != nil {
				return nativeResult(name, "UNKNOWN", "XML da tarefa de backup inválido")
			}
			success = task.LastTaskResult == 0
			last, _ = nativeParseTime(task.LastRunTime)
		}
	}
	if !success {
		return nativeResult(name, "UNKNOWN", "Última execução sem sucesso")
	}
	if last.IsZero() {
		return nativeResult(name, "UNKNOWN", "Último backup sem horário disponível")
	}
	r, _ := evaluateBackup(s.Name, time.Now(), last, s.WarnHours, s.CritHours)
	return r
}
func serviceListNative(ctx context.Context, s config.ServiceListCheckSpec) PluginResult {
	name := nativeName(s.Name, "Synapse: Serviços: ")
	if s.OS != "windows" {
		return nativeResult(name, "UNKNOWN", "Lista configurada para outro SO")
	}
	states := make([]nativeServiceState, 0, len(s.Services))
	toolAvailable := true
	for _, service := range s.Services {
		raw, ok, err := nativeCommand(ctx, 3*time.Second, "sc", "query", service)
		if !ok {
			toolAvailable = false
		}
		state, up := parseSCQueryState(windowsNativeOutput(raw))
		if err != nil || !ok {
			up = false
			state = "missing"
		}
		states = append(states, nativeServiceState{name: service, state: state, active: up})
	}
	return evaluateServiceList(s, states, toolAvailable)
}
