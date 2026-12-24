// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import "testing"

const ataSmartJSON = `{
  "json_format_version": [1, 0],
  "smartctl": {"version": [7, 3], "exit_status": 0},
  "device": {"name": "/dev/sda", "info_name": "/dev/sda", "protocol": "ATA"},
  "model_family": "Western Digital Blue",
  "model_name": "WDC WD10EZEX-00WN4A0",
  "serial_number": "WD-WCC6Y1234567",
  "smart_status": {"passed": true},
  "temperature": {"current": 38},
  "ata_smart_attributes": {"table": [
    {"id": 5, "name": "Reallocated_Sector_Ct", "value": 100, "raw": {"value": 0, "string": "0"}},
    {"id": 9, "name": "Power_On_Hours", "value": 99, "raw": {"value": 12345, "string": "12345"}},
    {"id": 197, "name": "Current_Pending_Sector", "value": 100, "raw": {"value": 8, "string": "8"}},
    {"id": 198, "name": "Offline_Uncorrectable", "value": 100, "raw": {"value": 0, "string": "0"}}
  ]}
}`

const nvmeSmartJSON = `{
  "smartctl": {"exit_status": 0},
  "model_name": "Samsung SSD 980 PRO 1TB",
  "serial_number": "S5GXNF0R123456",
  "smart_status": {"passed": true},
  "nvme_smart_health_information_log": {
    "critical_warning": 0, "temperature": 311, "available_spare": 100,
    "percentage_used": 12, "media_errors": 0, "power_on_hours": 8760
  }
}`

func TestParseSmartctlJSONATA(t *testing.T) {
	res, ok := parseSmartctlJSON("sda", []byte(ataSmartJSON))
	if !ok {
		t.Fatal("json inválido")
	}
	if res.Health != "PASSED" || res.Model != "WDC WD10EZEX-00WN4A0" || res.Serial != "WD-WCC6Y1234567" {
		t.Fatalf("dados básicos: %+v", res)
	}
	if res.TemperatureC == nil || *res.TemperatureC != 38 {
		t.Fatalf("temperatura: %v", res.TemperatureC)
	}
	if res.PendingSectors == nil || *res.PendingSectors != 8 || res.ReallocatedSectors == nil || *res.ReallocatedSectors != 0 {
		t.Fatalf("setores: %+v %+v", res.PendingSectors, res.ReallocatedSectors)
	}
	if res.PowerOnHours == nil || *res.PowerOnHours != 12345 {
		t.Fatalf("horas: %v", res.PowerOnHours)
	}
}

func TestParseSmartctlJSONNVMeKelvin(t *testing.T) {
	res, ok := parseSmartctlJSON("nvme0n1", []byte(nvmeSmartJSON))
	if !ok || res.Health != "PASSED" {
		t.Fatalf("nvme: %+v ok=%v", res, ok)
	}
	if res.TemperatureC == nil || *res.TemperatureC < 37.5 || *res.TemperatureC > 38.2 {
		t.Fatalf("kelvin→celsius: %v", res.TemperatureC)
	}
	if res.WearPercent == nil || *res.WearPercent != 12 || res.PowerOnHours == nil || *res.PowerOnHours != 8760 {
		t.Fatalf("desgaste/horas: %+v", res)
	}
}

func TestParseSmartctlJSONFailedHealth(t *testing.T) {
	res, ok := parseSmartctlJSON("sdb", []byte(`{"smartctl":{"exit_status":24},"smart_status":{"passed":false,"string":"FAILED!"}}`))
	if !ok || res.Health != "FAILED" {
		t.Fatalf("falha SMART: %+v", res)
	}
	res, _ = parseSmartctlJSON("sdc", []byte(`{"smartctl":{"exit_status":8},"smart_status":{"string":""}}`))
	if res.Health != "FAILED" {
		t.Fatalf("exit bit 3 deve indicar falha: %+v", res)
	}
}

func TestParseSmartctlTextFallback(t *testing.T) {
	text := `Model Family:     Seagate BarraCuda
Serial Number:    ZDN123
SMART overall-health self-assessment test result: PASSED
ID# ATTRIBUTE_NAME          FLAG     VALUE WORST THRESH TYPE      UPDATED  WHEN_FAILED RAW_VALUE
194 Temperature_Celsius     0x0022   034   045   000    Old_age   Always       -       34
197 Current_Pending_Sector  0x0012   100   100   000    Old_age   Always       -       0
`
	res := parseSmartctlText("sdc", text)
	if res.Health != "PASSED" || res.Serial != "ZDN123" {
		t.Fatalf("texto: %+v", res)
	}
	if res.TemperatureC == nil || *res.TemperatureC != 34 {
		t.Fatalf("temperatura texto: %v", res.TemperatureC)
	}
	if res.PendingSectors == nil || *res.PendingSectors != 0 {
		t.Fatalf("pendentes texto: %v", res.PendingSectors)
	}
}

func TestNormalizeSmartDeviceIDs(t *testing.T) {
	got := NormalizeSmartDeviceIDs([]string{" sda ", "sda", "../../etc/passwd", "sda;rm", "nvme0n1", ""})
	if len(got) != 2 || got[0] != "sda" || got[1] != "nvme0n1" {
		t.Fatalf("normalização: %v", got)
	}
	if !ValidSmartDeviceID("2C530012-ABCD_1:2") || ValidSmartDeviceID("/dev/sda") || ValidSmartDeviceID("-x") {
		t.Fatal("validação de id")
	}
	// Get-PhysicalDisk (Windows) devolve UniqueId entre chaves.
	if !ValidSmartDeviceID("{0d4c2f11-1111-2222-3333-444455556666}") || ValidSmartDeviceID("{/etc/passwd}") || ValidSmartDeviceID("{}") {
		t.Fatal("validação de UniqueId Windows")
	}
}
