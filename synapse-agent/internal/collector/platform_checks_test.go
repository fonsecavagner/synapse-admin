// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"strings"
	"testing"
)

func TestParseDockerContainerStatusOutput(t *testing.T) {
	input := "running|Up 2 minutes (healthy)\nexited|Exited (0) 1 hour ago\nrunning|Up 4 seconds (unhealthy)\n"
	running, stopped, unhealthy := parseDockerContainerStatusOutput(input)
	if running != 2 || stopped != 1 || unhealthy != 1 {
		t.Fatalf("got running/stopped/unhealthy=%d/%d/%d, want 2/1/1", running, stopped, unhealthy)
	}
}

func TestParseDockerStatsOutputAggregatesAndRejectsInvalidJSON(t *testing.T) {
	input := "{\"CPUPerc\":\"172.50%\",\"MemPerc\":\"64.25%\"}\n{\"CPUPerc\":\"40.00%\",\"MemPerc\":\"88.00%\"}\n"
	count, cpu, memory, err := parseDockerStatsOutput(input)
	if err != nil || count != 2 || cpu != 172.5 || memory != 88 {
		t.Fatalf("unexpected Docker stats aggregate count=%d cpu=%v memory=%v err=%v", count, cpu, memory, err)
	}
	if _, _, _, err := parseDockerStatsOutput("not-json"); err == nil {
		t.Fatal("invalid Docker stats must not be treated as healthy")
	}
	if _, _, _, err := parseDockerStatsOutput(`{"CPUPerc":"0%"}`); err == nil {
		t.Fatal("missing Docker memory percentage must not become zero")
	}
	if count, cpu, memory, err := parseDockerStatsOutput(""); err != nil || count != 0 || cpu != 0 || memory != 0 {
		t.Fatalf("empty stats should be valid zero inventory: count=%d cpu=%v memory=%v err=%v", count, cpu, memory, err)
	}
}

func TestParsePodmanContainersJSON(t *testing.T) {
	input := `[
		{"State":"running","Status":"Up 3 minutes (healthy)","Health":"healthy"},
		{"State":"running","Status":"Up 1 minute (unhealthy)","Health":"unhealthy"},
		{"State":"exited","Status":"Exited (0) 3 hours ago"}
	]`
	running, stopped, unhealthy, err := parsePodmanContainersJSON(input)
	if err != nil {
		t.Fatal(err)
	}
	if running != 2 || stopped != 1 || unhealthy != 1 {
		t.Fatalf("got running/stopped/unhealthy=%d/%d/%d, want 2/1/1", running, stopped, unhealthy)
	}
}

func TestParsePodmanContainersJSONEmptyAndInvalid(t *testing.T) {
	running, stopped, unhealthy, err := parsePodmanContainersJSON("[]")
	if err != nil || running != 0 || stopped != 0 || unhealthy != 0 {
		t.Fatalf("empty inventory should be valid zero counts; got %d/%d/%d err=%v", running, stopped, unhealthy, err)
	}
	if _, _, _, err := parsePodmanContainersJSON("not-json"); err == nil {
		t.Fatal("invalid JSON unexpectedly accepted")
	}
}

func TestParseNamedInventoryDoesNotExposeOrCountBlankLines(t *testing.T) {
	if got := parseNamedInventory("\n vm-one \n\nvm-two\n"); got != 2 {
		t.Fatalf("got %d entries, want 2", got)
	}
	if got := parseNamedInventory(" \n\t\n"); got != 0 {
		t.Fatalf("blank inventory count = %d, want 0", got)
	}
}

func TestPlatformReadCommandAllowlistIsClosedAndReadOnly(t *testing.T) {
	want := map[string]platformReadCommandSpec{
		"podman_containers": {executable: "podman", args: []string{"ps", "--all", "--format", "json"}},
		"podman_stats":      {executable: "podman", args: []string{"stats", "--no-stream", "--format", "json"}},
		"libvirt_domains":   {executable: "virsh", args: []string{"--readonly", "-c", "qemu:///system", "domstats", "--all", "--state", "--cpu-total", "--balloon", "--block", "--interface"}},
		"lxc_containers":    {executable: "lxc-ls", args: []string{"--defined", "-1"}},
		"lxc_running":       {executable: "lxc-ls", args: []string{"--running", "-1"}},
		"proxmox_cluster":   {executable: "pvesh", args: []string{"get", "/cluster/status", "--output-format", "json"}},
		"proxmox_guests":    {executable: "pvesh", args: []string{"get", "/cluster/resources", "--type", "vm", "--output-format", "json"}},
	}
	if len(platformReadCommands) != len(want) {
		t.Fatalf("allowlist contains %d commands, expected exactly %d", len(platformReadCommands), len(want))
	}
	for id, expected := range want {
		actual, ok := platformReadCommands[id]
		if !ok || actual.executable != expected.executable || strings.Join(actual.args, "\x00") != strings.Join(expected.args, "\x00") {
			t.Errorf("unexpected command specification for %q: %+v", id, actual)
		}
	}
	if _, available, err := runPlatformReadCommand(context.Background(), "not-allowlisted"); available || err == nil {
		t.Fatalf("unapproved command must fail closed; available=%v err=%v", available, err)
	}
}

func TestParsePodmanStatsJSONSupportsArrayAndLineObjects(t *testing.T) {
	for _, input := range []string{
		`[{"cpu_percent":"120.0%","mem_percent":"70.0%"},{"CPU %":"30.0%","Mem %":"91.5%"}]`,
		"{\"cpu_percent\":\"120.0%\",\"mem_percent\":\"70.0%\"}\n{\"CPU %\":\"30.0%\",\"Mem %\":\"91.5%\"}\n",
	} {
		count, cpu, memory, err := parsePodmanStatsJSON(input)
		if err != nil || count != 2 || cpu != 120 || memory != 91.5 {
			t.Fatalf("unexpected Podman stats parse count=%d cpu=%v memory=%v err=%v", count, cpu, memory, err)
		}
	}
	if _, _, _, err := parsePodmanStatsJSON("bad-json"); err == nil {
		t.Fatal("invalid Podman stats must fail closed")
	}
	if _, _, _, err := parsePodmanStatsJSON(`[{"cpu_percent":"0%"}]`); err == nil {
		t.Fatal("missing Podman memory percentage must not become zero")
	}
}

func TestParseProxmoxClusterJSON(t *testing.T) {
	nodes, offline, quorate, err := parseProxmoxClusterJSON(`[{"type":"cluster","quorate":1},{"type":"node","online":1},{"type":"node","online":0}]`)
	if err != nil || nodes != 2 || offline != 1 || quorate == nil || !*quorate {
		t.Fatalf("unexpected Proxmox cluster parse: nodes=%d offline=%d quorum=%v err=%v", nodes, offline, quorate, err)
	}
	if _, _, _, err := parseProxmoxClusterJSON("not-json"); err == nil {
		t.Fatal("invalid Proxmox JSON must fail closed")
	}
}

func TestParseProxmoxResourcesAggregatesOnlyVMAndLXC(t *testing.T) {
	guests, running, stopped, cpuPct, memPct, err := parseProxmoxResourcesJSON(`[
		{"type":"qemu","status":"running","cpu":0.25,"maxcpu":2,"mem":524288,"maxmem":1048576},
		{"type":"lxc","status":"stopped","cpu":0,"maxcpu":1,"mem":0,"maxmem":1048576},
		{"type":"node","status":"online","cpu":0.9,"maxcpu":1,"mem":999,"maxmem":1000}
	]`)
	if err != nil || guests != 2 || running != 1 || stopped != 1 || cpuPct != 8.33 || memPct != 25 {
		t.Fatalf("unexpected Proxmox aggregate: %d/%d/%d cpu=%v memory=%v err=%v", guests, running, stopped, cpuPct, memPct, err)
	}
}

func TestParseLibvirtDomainStatsAggregatesReadOnlyCounters(t *testing.T) {
	domains, running, paused, cpu, rss := parseLibvirtDomainStats("Domain: 'a' (uuid-a)\nstate.state=1\ncpu.time=100\nballoon.rss=256\nDomain: 'b' (uuid-b)\nstate.state=3\ncpu.time=300\nballoon.rss=512\n")
	if domains != 2 || running != 1 || paused != 1 || cpu != 400 || rss != 768 {
		t.Fatalf("unexpected libvirt aggregate: domains=%d running=%d paused=%d cpu=%d rss=%d", domains, running, paused, cpu, rss)
	}
}

func TestPlatformOutputIsCapped(t *testing.T) {
	var out cappedOutput
	payload := strings.Repeat("x", platformCheckOutputLimit+32)
	if n, err := out.Write([]byte(payload)); err != nil || n != len(payload) {
		t.Fatalf("capped writer result n=%d err=%v", n, err)
	}
	if !out.overflow || len(out.data) != platformCheckOutputLimit {
		t.Fatalf("output cap not enforced: overflow=%v len=%d", out.overflow, len(out.data))
	}
}

func TestPlatformServiceCatalogCoverageAvoidsInventingNutanixSignals(t *testing.T) {
	for _, name := range []string{"pvedaemon", "pveproxy", "pve-cluster", "vmms", "vmcompute", "podman", "kubelet", "k3s", "libvirtd", "qemu-guest-agent"} {
		if _, ok := MatchKnownService(name); !ok {
			t.Errorf("expected existing service catalog to recognize %q", name)
		}
	}
	if _, ok := MatchKnownService("nutanix-prism-api"); ok {
		t.Fatal("do not classify speculative Nutanix service names without a verified interface")
	}
}

func TestHyperVLocalCheckOutputProducesExpectedMetrics(t *testing.T) {
	line := `0 "Synapse: Hyper-V VMs" vms_total=4|vms_running=1|vms_off=1|vms_saved=1|vms_paused=1|vms_other=0|vms_cpu_usage_max_percent=71|vms_memory_assigned_bytes=4294967296 Hyper-V: 1/4 em execução`
	got := ParsePluginLocalOutput(line, "fallback", "builtin_synapse", "")
	if len(got) != 1 || got[0].Name != "Synapse: Hyper-V VMs" || got[0].Status != "OK" || len(got[0].Metrics) != 8 {
		t.Fatalf("unexpected parsed Hyper-V check result: %+v", got)
	}
}

func TestLocalCheckStateThreeMapsToUnknown(t *testing.T) {
	for _, state := range []string{"3", "UNKNOWN"} {
		got := ParsePluginLocalOutput(state+` "Synapse: Hyper-V VMs" - Consulta indisponível`, "fallback", "builtin_synapse", "")
		if len(got) != 1 || got[0].Status != "UNKNOWN" {
			t.Errorf("state %q should map to UNKNOWN, got %+v", state, got)
		}
	}
}

func BenchmarkParseDockerStatsOutput(b *testing.B) {
	input := strings.Repeat("{\"CPUPerc\":\"42.5%\",\"MemPerc\":\"63.2%\"}\n", 100)
	b.ReportAllocs()
	b.SetBytes(int64(len(input)))
	for i := 0; i < b.N; i++ {
		if _, _, _, err := parseDockerStatsOutput(input); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParsePodmanStatsJSON(b *testing.B) {
	input := `[{"cpu_percent":"42.5%","mem_percent":"63.2%"},{"cpu_percent":"10.0%","mem_percent":"22.0%"}]`
	b.ReportAllocs()
	b.SetBytes(int64(len(input)))
	for i := 0; i < b.N; i++ {
		if _, _, _, err := parsePodmanStatsJSON(input); err != nil {
			b.Fatal(err)
		}
	}
}
