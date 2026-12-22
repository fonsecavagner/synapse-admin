// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"

	"synapse-agent/internal/config"
)

const (
	oidSysDescr      = ".1.3.6.1.2.1.1.1.0"
	oidSysUpTime     = ".1.3.6.1.2.1.1.3.0"
	oidSysName       = ".1.3.6.1.2.1.1.5.0"
	oidIfDescr       = ".1.3.6.1.2.1.2.2.1.2"
	oidIfSpeed       = ".1.3.6.1.2.1.2.2.1.5"
	oidIfOperStatus  = ".1.3.6.1.2.1.2.2.1.8"
	oidIfInOctets    = ".1.3.6.1.2.1.2.2.1.10"
	oidIfOutOctets   = ".1.3.6.1.2.1.2.2.1.16"
	oidIfHCInOctets  = ".1.3.6.1.2.1.31.1.1.1.6"
	oidIfHCOutOctets = ".1.3.6.1.2.1.31.1.1.1.10"
	oidIfHighSpeed   = ".1.3.6.1.2.1.31.1.1.1.15"
	oidHrProcLoad    = ".1.3.6.1.2.1.25.3.3.1.2"
	oidHrStorType    = ".1.3.6.1.2.1.25.2.3.1.2"
	oidHrStorSize    = ".1.3.6.1.2.1.25.2.3.1.5"
	oidHrStorUsed    = ".1.3.6.1.2.1.25.2.3.1.6"
	oidHrStorRAM     = ".1.3.6.1.2.1.25.2.1.2"
	maxWalkEntries   = 64
)

// CollectSNMP polls all configured SNMP v1/v2c/v3 targets, including equipment-specific MIB OIDs pushed by the server.
func CollectSNMP(ctx context.Context, targets []config.SNMPTarget) []SNMPResult {
	results := make([]SNMPResult, 0, len(targets))
	for _, target := range targets {
		if ctx.Err() != nil {
			break
		}
		results = append(results, pollSingleSNMP(ctx, target))
	}
	return results
}

func pollSingleSNMP(ctx context.Context, target config.SNMPTarget) SNMPResult {
	res := SNMPResult{
		TargetMachineID: target.TargetMachineID,
		Name:            target.Name,
		Host:            target.Host,
		Version:         target.Version,
		Status:          "OK",
		ExtraOIDs:       make(map[string]any),
	}

	client, err := buildSNMPClient(ctx, target)
	if err != nil {
		res.Status = "CRIT"
		res.Error = err.Error()
		return res
	}
	if err := client.Connect(); err != nil {
		res.Status = "CRIT"
		res.Error = fmt.Sprintf("falha ao abrir sessão SNMP: %v", err)
		return res
	}
	defer func() {
		if client.Conn != nil {
			_ = client.Conn.Close()
		}
	}()

	// 1. Standard RFC-1213 system OIDs
	pkt, err := client.Get([]string{oidSysDescr, oidSysUpTime, oidSysName})
	if err != nil {
		res.Status = "CRIT"
		res.Error = fmt.Sprintf("falha na consulta SNMP (system): %v", err)
		return res
	}
	for _, pdu := range pkt.Variables {
		switch normalizeOID(pdu.Name) {
		case oidSysDescr:
			res.SysDescr = pduString(pdu)
		case oidSysName:
			res.SysName = pduString(pdu)
		case oidSysUpTime:
			// sysUpTime is in TimeTicks (hundredths of a second)
			res.SysUptimeSeconds = uint64(gosnmp.ToBigInt(pdu.Value).Uint64() / 100)
		}
	}

	// 2. Interfaces (IF-MIB)
	res.Interfaces = pollSNMPInterfaces(client)

	// 3. CPU & RAM via HOST-RESOURCES-MIB (best-effort)
	if cpuPct, ok := pollHostResourcesCPU(client); ok {
		res.CPUPercent = &cpuPct
	}
	if ramPct, ok := pollHostResourcesRAM(client); ok {
		res.RAMPercent = &ramPct
	}

	// 4. Equipment-specific MIB OIDs pushed by server (GET or WALK)
	for _, spec := range target.MIBOIDs {
		oid := normalizeOID(spec.OID)
		if oid == "" {
			continue
		}
		label := strings.TrimSpace(spec.Label)
		if label == "" {
			label = oid
		}
		mode := strings.ToLower(strings.TrimSpace(spec.Mode))
		if mode == "walk" {
			walkMap := make(map[string]any)
			count := 0
			_ = walkLimited(client, oid, func(pdu gosnmp.SnmpPDU) error {
				if count >= maxWalkEntries {
					return errWalkLimit
				}
				suffix := strings.TrimPrefix(normalizeOID(pdu.Name), oid)
				suffix = strings.TrimPrefix(suffix, ".")
				if suffix == "" {
					suffix = "0"
				}
				walkMap[suffix] = pduValue(pdu)
				count++
				return nil
			})
			if len(walkMap) > 0 {
				res.ExtraOIDs[label] = map[string]any{
					"oid":     oid,
					"mode":    "walk",
					"unit":    spec.Unit,
					"profile": spec.Profile,
					"values":  walkMap,
				}
			}
		} else {
			if gp, err := client.Get([]string{oid}); err == nil && len(gp.Variables) > 0 {
				v := gp.Variables[0]
				if v.Type != gosnmp.NoSuchObject && v.Type != gosnmp.NoSuchInstance && v.Type != gosnmp.EndOfMibView {
					val := pduValue(v)
					if spec.Unit != "" || spec.Profile != "" {
						res.ExtraOIDs[label] = map[string]any{
							"oid":     oid,
							"mode":    "get",
							"unit":    spec.Unit,
							"profile": spec.Profile,
							"value":   val,
						}
					} else {
						res.ExtraOIDs[label] = val
					}
				}
			}
		}
	}

	// 5. Legacy/direct extra_oids map (GET)
	for label, rawOID := range target.ExtraOIDs {
		if _, exists := res.ExtraOIDs[label]; exists {
			continue
		}
		oid := normalizeOID(rawOID)
		if oid == "" {
			continue
		}
		if gp, err := client.Get([]string{oid}); err == nil && len(gp.Variables) > 0 {
			v := gp.Variables[0]
			if v.Type != gosnmp.NoSuchObject && v.Type != gosnmp.NoSuchInstance && v.Type != gosnmp.EndOfMibView {
				res.ExtraOIDs[label] = pduValue(v)
			}
		}
	}

	if len(res.ExtraOIDs) == 0 {
		res.ExtraOIDs = nil
	}
	return res
}

var errWalkLimit = fmt.Errorf("walk limit reached")

func walkLimited(client *gosnmp.GoSNMP, rootOID string, fn gosnmp.WalkFunc) error {
	var err error
	if client.Version == gosnmp.Version1 {
		err = client.Walk(rootOID, fn)
	} else {
		err = client.BulkWalk(rootOID, fn)
	}
	if err == errWalkLimit {
		return nil
	}
	return err
}

func buildSNMPClient(ctx context.Context, target config.SNMPTarget) (*gosnmp.GoSNMP, error) {
	port := uint16(161)
	if target.Port > 0 && target.Port <= 65535 {
		port = uint16(target.Port)
	}
	g := &gosnmp.GoSNMP{
		Target:    target.Host,
		Port:      port,
		Timeout:   4 * time.Second,
		Retries:   1,
		Context:   ctx,
		MaxOids:   gosnmp.MaxOids,
		Transport: "udp",
	}

	switch strings.ToLower(strings.TrimSpace(target.Version)) {
	case "v1":
		g.Version = gosnmp.Version1
		g.Community = target.Community
		if g.Community == "" {
			g.Community = "public"
		}
	case "v2c", "":
		g.Version = gosnmp.Version2c
		g.Community = target.Community
		if g.Community == "" {
			g.Community = "public"
		}
	case "v3":
		g.Version = gosnmp.Version3
		g.SecurityModel = gosnmp.UserSecurityModel
		sec := &gosnmp.UsmSecurityParameters{
			UserName: target.V3Username,
		}
		switch target.V3SecurityLevel {
		case "noAuthNoPriv":
			g.MsgFlags = gosnmp.NoAuthNoPriv
		case "authNoPriv":
			g.MsgFlags = gosnmp.AuthNoPriv
			sec.AuthenticationProtocol = mapAuthProto(target.V3AuthProtocol)
			sec.AuthenticationPassphrase = target.V3AuthPassword
		default:
			g.MsgFlags = gosnmp.AuthPriv
			sec.AuthenticationProtocol = mapAuthProto(target.V3AuthProtocol)
			sec.AuthenticationPassphrase = target.V3AuthPassword
			sec.PrivacyProtocol = mapPrivProto(target.V3PrivProtocol)
			sec.PrivacyPassphrase = target.V3PrivPassword
		}
		g.SecurityParameters = sec
	default:
		return nil, fmt.Errorf("versão SNMP não suportada: %s", target.Version)
	}
	return g, nil
}

func mapAuthProto(p string) gosnmp.SnmpV3AuthProtocol {
	switch strings.ToUpper(strings.TrimSpace(p)) {
	case "MD5":
		return gosnmp.MD5
	case "SHA":
		return gosnmp.SHA
	case "SHA512":
		return gosnmp.SHA512
	default:
		return gosnmp.SHA256
	}
}

func mapPrivProto(p string) gosnmp.SnmpV3PrivProtocol {
	switch strings.ToUpper(strings.TrimSpace(p)) {
	case "DES":
		return gosnmp.DES
	case "AES192":
		return gosnmp.AES192
	case "AES256":
		return gosnmp.AES256
	default:
		return gosnmp.AES
	}
}

func pollSNMPInterfaces(client *gosnmp.GoSNMP) []SNMPInterface {
	byIdx := make(map[int]*SNMPInterface)
	ensure := func(idx int) *SNMPInterface {
		if it, ok := byIdx[idx]; ok {
			return it
		}
		it := &SNMPInterface{Index: idx, OperStatus: "unknown", InCounterBits: 32, OutCounterBits: 32}
		byIdx[idx] = it
		return it
	}
	parseIdx := func(fullOID, prefix string) (int, bool) {
		n := normalizeOID(fullOID)
		if !strings.HasPrefix(n, prefix+".") {
			return 0, false
		}
		idx, err := strconv.Atoi(strings.TrimPrefix(n, prefix+"."))
		return idx, err == nil
	}

	count := 0
	_ = walkLimited(client, oidIfDescr, func(pdu gosnmp.SnmpPDU) error {
		if count >= maxWalkEntries {
			return errWalkLimit
		}
		if idx, ok := parseIdx(pdu.Name, oidIfDescr); ok {
			ensure(idx).Name = pduString(pdu)
			count++
		}
		return nil
	})
	if len(byIdx) == 0 {
		return nil
	}
	_ = walkLimited(client, oidIfOperStatus, func(pdu gosnmp.SnmpPDU) error {
		if idx, ok := parseIdx(pdu.Name, oidIfOperStatus); ok {
			if it, exists := byIdx[idx]; exists {
				if gosnmp.ToBigInt(pdu.Value).Int64() == 1 {
					it.OperStatus = "up"
				} else {
					it.OperStatus = "down"
				}
			}
		}
		return nil
	})
	_ = walkLimited(client, oidIfSpeed, func(pdu gosnmp.SnmpPDU) error {
		if idx, ok := parseIdx(pdu.Name, oidIfSpeed); ok {
			if it, exists := byIdx[idx]; exists {
				it.SpeedMbps = gosnmp.ToBigInt(pdu.Value).Uint64() / 1_000_000
			}
		}
		return nil
	})
	// ifHighSpeed is expressed in Mbps and avoids ifSpeed's 32-bit b/s limit.
	_ = walkLimited(client, oidIfHighSpeed, func(pdu gosnmp.SnmpPDU) error {
		if idx, ok := parseIdx(pdu.Name, oidIfHighSpeed); ok {
			if it, exists := byIdx[idx]; exists {
				if highSpeed := gosnmp.ToBigInt(pdu.Value).Uint64(); highSpeed > 0 {
					it.SpeedMbps = highSpeed
				}
			}
		}
		return nil
	})
	_ = walkLimited(client, oidIfInOctets, func(pdu gosnmp.SnmpPDU) error {
		if idx, ok := parseIdx(pdu.Name, oidIfInOctets); ok {
			if it, exists := byIdx[idx]; exists {
				it.InOctets = gosnmp.ToBigInt(pdu.Value).Uint64()
			}
		}
		return nil
	})
	_ = walkLimited(client, oidIfOutOctets, func(pdu gosnmp.SnmpPDU) error {
		if idx, ok := parseIdx(pdu.Name, oidIfOutOctets); ok {
			if it, exists := byIdx[idx]; exists {
				it.OutOctets = gosnmp.ToBigInt(pdu.Value).Uint64()
			}
		}
		return nil
	})
	// Prefer IF-MIB high-capacity counters; classic Counter32 remains the fallback.
	_ = walkLimited(client, oidIfHCInOctets, func(pdu gosnmp.SnmpPDU) error {
		if idx, ok := parseIdx(pdu.Name, oidIfHCInOctets); ok {
			if it, exists := byIdx[idx]; exists {
				it.InOctets = gosnmp.ToBigInt(pdu.Value).Uint64()
				it.InCounterBits = 64
			}
		}
		return nil
	})
	_ = walkLimited(client, oidIfHCOutOctets, func(pdu gosnmp.SnmpPDU) error {
		if idx, ok := parseIdx(pdu.Name, oidIfHCOutOctets); ok {
			if it, exists := byIdx[idx]; exists {
				it.OutOctets = gosnmp.ToBigInt(pdu.Value).Uint64()
				it.OutCounterBits = 64
			}
		}
		return nil
	})

	keys := make([]int, 0, len(byIdx))
	for k := range byIdx {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	out := make([]SNMPInterface, 0, len(keys))
	for _, k := range keys {
		out = append(out, *byIdx[k])
	}
	return out
}

func pollHostResourcesCPU(client *gosnmp.GoSNMP) (float64, bool) {
	var sum float64
	var cnt int
	_ = walkLimited(client, oidHrProcLoad, func(pdu gosnmp.SnmpPDU) error {
		if cnt >= maxWalkEntries {
			return errWalkLimit
		}
		sum += float64(gosnmp.ToBigInt(pdu.Value).Int64())
		cnt++
		return nil
	})
	if cnt == 0 {
		return 0, false
	}
	return round2(sum / float64(cnt)), true
}

func pollHostResourcesRAM(client *gosnmp.GoSNMP) (float64, bool) {
	ramIdx := -1
	_ = walkLimited(client, oidHrStorType, func(pdu gosnmp.SnmpPDU) error {
		if normalizeOID(pduString(pdu)) == oidHrStorRAM {
			parts := strings.Split(normalizeOID(pdu.Name), ".")
			if idx, err := strconv.Atoi(parts[len(parts)-1]); err == nil {
				ramIdx = idx
				return errWalkLimit
			}
		}
		return nil
	})
	if ramIdx < 0 {
		return 0, false
	}
	sizeOID := fmt.Sprintf("%s.%d", oidHrStorSize, ramIdx)
	usedOID := fmt.Sprintf("%s.%d", oidHrStorUsed, ramIdx)
	pkt, err := client.Get([]string{sizeOID, usedOID})
	if err != nil || len(pkt.Variables) < 2 {
		return 0, false
	}
	total := float64(gosnmp.ToBigInt(pkt.Variables[0].Value).Int64())
	used := float64(gosnmp.ToBigInt(pkt.Variables[1].Value).Int64())
	if total <= 0 {
		return 0, false
	}
	return round2((used / total) * 100.0), true
}

func normalizeOID(oid string) string {
	s := strings.TrimSpace(oid)
	if s == "" {
		return ""
	}
	if !strings.HasPrefix(s, ".") {
		s = "." + s
	}
	return s
}

func pduString(pdu gosnmp.SnmpPDU) string {
	switch v := pdu.Value.(type) {
	case []byte:
		return strings.TrimSpace(string(v))
	case string:
		return strings.TrimSpace(v)
	default:
		return strings.TrimSpace(fmt.Sprintf("%v", v))
	}
}

func pduValue(pdu gosnmp.SnmpPDU) any {
	if pdu.Type == gosnmp.Counter64 {
		return gosnmp.ToBigInt(pdu.Value).Uint64()
	}
	switch pdu.Type {
	case gosnmp.Integer, gosnmp.Counter32, gosnmp.Gauge32, gosnmp.TimeTicks, gosnmp.Uinteger32:
		return gosnmp.ToBigInt(pdu.Value).Int64()
	default:
		return pduString(pdu)
	}
}
