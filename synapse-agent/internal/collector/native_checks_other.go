//go:build !windows

// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"synapse-agent/internal/config"
)

func parseSystemdShow(raw string) map[string]string {
	props := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			props[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return props
}
func systemdTimestamp(raw string) (time.Time, error) { return nativeParseTime(raw) }
func backupNative(ctx context.Context, s config.BackupCheckSpec) PluginResult {
	name := nativeName(s.Name, "Synapse: Backup: ")
	if s.Kind != "systemd_unit" {
		return nativeResult(name, "UNKNOWN", "Backup nativo não suportado neste SO")
	}
	raw, available, err := nativeCommand(ctx, 3*time.Second, "systemctl", "show", s.Target, "--no-pager", "-p", "ExecMainStartTimestamp", "-p", "ActiveState", "-p", "Result", "-p", "LastTriggerUSec", "-p", "Triggers")
	if !available {
		return nativeResult(name, "UNKNOWN", "systemctl indisponível")
	}
	if err != nil || strings.TrimSpace(raw) == "" {
		return nativeResult(name, "UNKNOWN", "Unidade de backup não encontrada ou indisponível")
	}
	p := parseSystemdShow(raw)
	if p["ActiveState"] == "" || strings.Contains(strings.ToLower(p["ActiveState"]), "not-found") {
		return nativeResult(name, "UNKNOWN", "Unidade de backup não encontrada")
	}
	lastRaw := p["ExecMainStartTimestamp"]
	isTimer := strings.HasSuffix(strings.TrimSpace(p["Triggers"]), ".service") || strings.HasSuffix(s.Target, ".timer")
	triggerTimeValid := false
	if isTimer && p["Triggers"] != "" {
		trigger := strings.TrimSpace(p["Triggers"])
		if !nativeTarget(trigger, false) {
			return nativeResult(name, "UNKNOWN", "Unidade acionada inválida")
		}
		triggerRaw, ok, triggerErr := nativeCommand(ctx, 3*time.Second, "systemctl", "show", trigger, "--no-pager", "-p", "ExecMainStartTimestamp", "-p", "Result")
		if ok && triggerErr == nil {
			props := parseSystemdShow(triggerRaw)
			if props["ExecMainStartTimestamp"] != "" && (props["Result"] == "" || props["Result"] == "success") {
				lastRaw = props["ExecMainStartTimestamp"]
				triggerTimeValid = true
			} else if props["Result"] != "" && props["Result"] != "success" {
				return nativeResult(name, "UNKNOWN", "Última execução sem sucesso")
			}
		}
	}
	if isTimer && !triggerTimeValid {
		raw, _, _ = nativeCommand(ctx, 3*time.Second, "systemctl", "list-timers", "--all", "--no-pager", "--no-legend")
		if t := parseSystemctlTimerLast(raw, s.Target); !t.IsZero() {
			lastRaw = t.Format(time.RFC3339)
		}
	}
	if !isTimer && p["Result"] != "" && p["Result"] != "success" {
		return nativeResult(name, "UNKNOWN", "Última execução sem sucesso")
	}
	last, timeErr := systemdTimestamp(lastRaw)
	if timeErr != nil && isTimer {
		stamp := filepath.Join("/var/lib/systemd/timers", "stamp-"+s.Target)
		if info, statErr := os.Stat(stamp); statErr == nil {
			last = info.ModTime()
			timeErr = nil
		}
	}
	if timeErr != nil {
		return nativeResult(name, "UNKNOWN", "Último backup sem horário disponível")
	}
	r, _ := evaluateBackup(s.Name, time.Now(), last, s.WarnHours, s.CritHours)
	return r
}
func parseSystemctlTimerLast(raw, target string) time.Time {
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		match := false
		for _, f := range fields {
			if strings.EqualFold(f, target) {
				match = true
				break
			}
		}
		if !match {
			continue
		}
		for i := 0; i+3 < len(fields); i++ {
			if len(fields[i]) != 10 {
				continue
			}
			if t, err := time.ParseInLocation("2006-01-02", fields[i], time.Local); err != nil || t.Year() < 2000 {
				continue
			}
			if _, err := time.Parse("15:04:05", fields[i+1]); err != nil {
				continue
			}
			zone := fields[i+2]
			layout := "2006-01-02 15:04:05 MST"
			value := strings.Join(fields[i:i+3], " ")
			if _, err := strconv.Atoi(strings.TrimPrefix(strings.TrimPrefix(zone, "+"), "-")); err == nil {
				layout = "2006-01-02 15:04:05 -0700"
			}
			if t, err := time.ParseInLocation(layout, value, time.Local); err == nil {
				return t
			}
		}
	}
	return time.Time{}
}
func serviceListNative(ctx context.Context, s config.ServiceListCheckSpec) PluginResult {
	name := nativeName(s.Name, "Synapse: Serviços: ")
	if s.OS != "windows" && runtime.GOOS != "linux" && runtime.GOOS != "freebsd" && runtime.GOOS != "darwin" && runtime.GOOS != "openbsd" {
		return nativeResult(name, "UNKNOWN", "SO de serviços não suportado")
	}
	states := make([]nativeServiceState, 0, len(s.Services))
	toolAvailable := true
	for _, service := range s.Services {
		raw, ok, err := nativeCommand(ctx, 3*time.Second, "systemctl", "is-active", service)
		if !ok {
			toolAvailable = false
		}
		state, up := parseSystemctlActive(raw)
		if err != nil || !ok {
			up = false
			state = "missing"
		}
		states = append(states, nativeServiceState{name: service, state: state, active: up})
	}
	return evaluateServiceList(s, states, toolAvailable)
}
