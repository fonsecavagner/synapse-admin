// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import "sync"

type firewallFingerprintState struct {
	sync.Mutex
	hash string
}

var firewallPolicyState firewallFingerprintState

func applyFirewallPolicy(result *PluginResult, hash string, available bool) {
	if !available || hash == "" || result.Name != "Synapse: Linux Firewall" {
		return
	}
	firewallPolicyState.Lock()
	defer firewallPolicyState.Unlock()
	changed := 0.0
	if firewallPolicyState.hash != "" && firewallPolicyState.hash != hash {
		changed = 1
		if result.Status == "OK" {
			result.Status = "WARN"
			result.Summary += " · política do firewall mudou desde o último ciclo"
		}
	}
	firewallPolicyState.hash = hash
	result.Metrics = append(result.Metrics, PluginMetric{Name: "policy_changed", Value: changed, Dir: MetricDirMax})
}
func augmentSynapsePlatformResults(results []PluginResult, hash string, available bool) {
	for i := range results {
		applyFirewallPolicy(&results[i], hash, available)
		if results[i].Name == "Synapse: Hyper-V VMs" && results[i].Status == "OK" {
			for _, metric := range results[i].Metrics {
				if (metric.Name == "vms_saved" || metric.Name == "vms_paused" || metric.Name == "checkpoints_old") && metric.Value > 0 {
					results[i].Status = "WARN"
					break
				}
			}
		}
	}
}
