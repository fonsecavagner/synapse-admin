// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"synapse-agent/internal/config"
)

func TestDockerPerContainerProblems(t *testing.T) {
	raw := "running|Up 3 minutes (unhealthy)|db|0\nrunning|Up 10 seconds|web|0\nrestarting|Restarting (1) 2 seconds ago|worker|6\nexited|Exited (0)|old|0\n"
	rows, problems, _ := parseDockerContainerDetails(raw)
	if len(rows) != 4 || len(problems) != 2 || problems["db"] != "unhealthy" || problems["worker"] != "restarting" {
		t.Fatalf("docker problems=%v rows=%+v", problems, rows)
	}
	status := "OK"
	if len(problems) > 0 {
		status = "WARN"
	}
	for _, row := range rows {
		if row.unhealthy {
			status = "CRIT"
		}
	}
	if status != "CRIT" {
		t.Fatal("unhealthy container must override WARN")
	}
	_, problems, _ = parseDockerContainerDetails("running|Up 2 hours|web|5\n")
	if !strings.Contains(problems["web"], "5") {
		t.Fatal("restart count>=5 missing")
	}
}
func TestProxmoxOldSnapshotsAndDatastoreCapacity(t *testing.T) {
	now := time.Now()
	raw := fmt.Sprintf(`[{"type":"qemu","status":"running","maxcpu":1,"maxmem":100,"cpu":0.2,"mem":50,"last_snapshot":%d},{"type":"storage","status":"available","name":"local-lvm","diskused":90,"maxdisk":100},{"type":"storage","status":"available","name":"fast","diskused":50,"maxdisk":100}]`, now.Add(-8*24*time.Hour).Unix())
	got, err := parseProxmoxInventory(raw, now)
	if err != nil || got.oldSnapshots != 1 || got.datastores != 2 || len(got.storage) != 2 || got.snapshotAge < 191 || got.snapshotAge > 193 {
		t.Fatalf("inventory=%+v err=%v", got, err)
	}
	if got.storage[0].Warn == nil || *got.storage[0].Warn != 85 || *got.storage[0].Crit != 92 || got.storage[0].Value != 90 {
		t.Fatalf("storage thresholds=%+v", got.storage[0])
	}
	raw = fmt.Sprintf(`[{"type":"lxc","snapshots":[{"name":"old","snaptime":%d},{"name":"new","ctime":%d}]}]`, now.Add(-200*time.Hour).UnixMilli(), now.Add(-time.Hour).Unix())
	got, err = parseProxmoxInventory(raw, now)
	if err != nil || got.oldSnapshots != 1 {
		t.Fatalf("snapshot array=%+v", got)
	}
	raw = `[{"type":"qemu","status":"running"}]`
	got, _ = parseProxmoxInventory(raw, now)
	if got.oldSnapshots != 0 || len(got.storage) != 0 || len(got.problems) != 0 {
		t.Fatal("absent snapshot/storage data must be silent")
	}
	if _, err := parseProxmoxInventory("not-json", now); err == nil {
		t.Fatal("invalid Proxmox inventory accepted")
	}
}
func TestLibvirtAbnormalStates(t *testing.T) {
	raw := "Domain: 'db' (uuid-db)\nstate.state=6\nDomain: 'web' (uuid-web)\nstate.state=5\nDomain: 'cache' (uuid-cache)\nstate.state=3\nDomain: 'ok' (uuid-ok)\nstate.state=1\n"
	states := parseLibvirtDomainStates(raw)
	if states["db"] != 6 || states["web"] != 5 || states["cache"] != 3 || states["ok"] != 1 {
		t.Fatalf("libvirt states=%v", states)
	}
	_, _, paused, _, _ := parseLibvirtDomainStats(raw)
	paused = 0
	status := "OK"
	for _, state := range states {
		switch state {
		case 3:
			paused++
			if status == "OK" {
				status = "WARN"
			}
		case 5:
			if status == "OK" {
				status = "WARN"
			}
		case 6:
			status = "CRIT"
		}
	}
	if paused != 1 || status != "CRIT" {
		t.Fatal("libvirt state priority incorrect")
	}
}
func TestLXCStateParsing(t *testing.T) {
	for _, state := range []string{"running", "stopped", "frozen", "paused"} {
		got, ok := parseLXCState("State: " + strings.ToUpper(state) + "\n")
		if !ok || got != state {
			t.Fatalf("parse LXC %s=%s/%v", state, got, ok)
		}
	}
	if _, ok := parseLXCState("not inventory"); ok {
		t.Fatal("invalid LXC state accepted")
	}
	if _, ok := parseLXCState("State: UNKNOWN"); ok {
		t.Fatal("unknown LXC state accepted")
	}
}
func TestFirewallPolicyFingerprintStableAndChanged(t *testing.T) {
	firewallPolicyState.Lock()
	firewallPolicyState.hash = ""
	firewallPolicyState.Unlock()
	result := nativeResult("Synapse: Linux Firewall", "OK", "nftables ativo")
	hash := stableFirewallRules(`[{"nftables":[{"chain":{"name":"input","handle":1}},{"rule":{"expr":[{"counter":{"packets":100,"bytes":2000}},{"accept":null}],"handle":2}}]}]`)
	other := stableFirewallRules(`[{"nftables":[{"chain":{"name":"input","handle":99}},{"rule":{"expr":[{"counter":{"packets":3,"bytes":4}},{"accept":null}],"handle":100}}]}]`)
	if hash != other {
		t.Fatal("volatile nft handles/counters changed policy hash")
	}
	applyFirewallPolicy(&result, hash, true)
	if result.Status != "OK" || result.Metrics[0].Value != 0 {
		t.Fatalf("baseline=%+v", result)
	}
	applyFirewallPolicy(&result, other, true)
	if result.Status != "OK" {
		t.Fatal("same policy must not warn")
	}
	changed := stableFirewallRules(`[{"nftables":[{"rule":{"expr":[{"drop":null}]}}]}]`)
	applyFirewallPolicy(&result, changed, true)
	if result.Status != "WARN" || result.Metrics[len(result.Metrics)-1].Value != 1 || !strings.Contains(result.Summary, "mudou") {
		t.Fatalf("change not warned=%+v", result)
	}
}
func TestHyperVSavedAndPausedWarningWithoutChangingExistingMetrics(t *testing.T) {
	for _, line := range []string{`0 "Synapse: Hyper-V VMs" vms_saved=1|vms_paused=0|checkpoints_old=0 Hyper-V`, `0 "Synapse: Hyper-V VMs" vms_saved=0|vms_paused=1|checkpoints_old=0 Hyper-V`} {
		results := ParsePluginLocalOutput(line, "fallback", "builtin_synapse", "")
		augmentSynapsePlatformResults(results, "", false)
		if len(results) != 1 || results[0].Status != "WARN" || len(results[0].Metrics) != 3 {
			t.Fatalf("Hyper-V state warning=%+v", results)
		}
	}
	results := ParsePluginLocalOutput(`0 "Synapse: Hyper-V VMs" checkpoints_old=1 Hyper-V: checkpoint antigo`, "fallback", "builtin_synapse", "")
	augmentSynapsePlatformResults(results, "", false)
	if len(results) != 1 || results[0].Status != "WARN" {
		t.Fatal("old Hyper-V checkpoint not WARN")
	}
}
func TestNativeServiceDownMetricDoesNotWarnOnZero(t *testing.T) {
	spec := config.ServiceListCheckSpec{Name: "test", OS: "linux", Services: []string{"cron", "sshd"}}
	r := evaluateServiceList(spec, []nativeServiceState{{name: "cron", active: true, state: "active"}, {name: "sshd", active: false, state: "inactive"}}, true)
	if r.Status != "CRIT" || r.Metrics[0].Value != 1 || *r.Metrics[0].Warn != 0 || *r.Metrics[0].Crit != 1 {
		t.Fatalf("missing service=%+v", r)
	}
	r = evaluateServiceList(spec, []nativeServiceState{{name: "cron", active: true, state: "active"}, {name: "sshd", active: true, state: "active"}}, true)
	if r.Status != "OK" || r.Metrics[0].Value != 0 {
		t.Fatalf("all active=%+v", r)
	}
}
