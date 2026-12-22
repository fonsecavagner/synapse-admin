// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"encoding/json"
	"math"
	"strings"
	"testing"

	"synapse-agent/internal/config"
)

func validRESTAPISpec() config.RESTAPICheckSpec {
	return config.RESTAPICheckSpec{
		Name: "service API", Host: "api.example.net", Port: 443, Path: "/v1/health",
		TimeoutSeconds: 5, AllowedHosts: []string{"api.example.net"}, AuthType: "none",
		Items: []config.RESTAPIItemSpec{{Name: "CPU", JSONPointer: "/metrics/cpu", Mode: "number", Direction: "higher_is_worse", Warn: 70, Crit: 90}},
	}
}

func TestRESTJSONPointerRFC6901AndArrayIndices(t *testing.T) {
	root := map[string]any{
		"a/b":   map[string]any{"~state": "ready"},
		"items": []any{map[string]any{"value": json.Number("12.5")}},
	}
	cases := []struct {
		pointer string
		want    any
	}{
		{"/a~1b/~0state", "ready"},
		{"/items/0/value", json.Number("12.5")},
	}
	for _, tc := range cases {
		got, ok := resolveJSONPointer(root, tc.pointer)
		if !ok || got != tc.want {
			t.Fatalf("pointer %q = %#v, %v; want %#v", tc.pointer, got, ok, tc.want)
		}
	}
	for _, pointer := range []string{"a/b", "/a~2b", "/items/00/value", "/items/9/value", "/items/-/value"} {
		if _, ok := resolveJSONPointer(root, pointer); ok {
			t.Errorf("pointer inválido/inexistente aceito: %q", pointer)
		}
	}
}

func TestRESTAPINumericThresholdDirectionsAndInvalidValues(t *testing.T) {
	item := config.RESTAPIItemSpec{Mode: "number", Direction: "higher_is_worse", Warn: 70, Crit: 90, Unit: "%"}
	for _, tc := range []struct {
		value string
		want  string
	}{{"69.9", "OK"}, {"70", "WARN"}, {"89.9", "WARN"}, {"90", "CRIT"}} {
		state, metric, _ := evaluateRESTAPIItem(item, json.Number(tc.value))
		if state != tc.want || metric == nil {
			t.Errorf("value %s => %s metric=%v; want %s", tc.value, state, metric, tc.want)
		}
	}
	item.Direction, item.Warn, item.Crit = "lower_is_worse", 20, 10
	for _, tc := range []struct {
		value string
		want  string
	}{{"20.1", "OK"}, {"20", "WARN"}, {"10", "CRIT"}} {
		state, _, _ := evaluateRESTAPIItem(item, json.Number(tc.value))
		if state != tc.want {
			t.Errorf("lower-is-worse %s => %s; want %s", tc.value, state, tc.want)
		}
	}
	for _, raw := range []any{"12", json.Number("NaN"), json.Number("+Inf"), nil} {
		state, _, _ := evaluateRESTAPIItem(item, raw)
		if state != "CRIT" {
			t.Errorf("valor inválido %#v retornou %s", raw, state)
		}
	}
	if _, metric, _ := evaluateRESTAPIItem(item, json.Number("NaN")); metric != nil {
		t.Fatal("métrica não finita deve ser omitida")
	}
	if _, metric, _ := evaluateRESTAPIItem(item, json.Number("1e9999")); metric != nil {
		t.Fatal("overflow numérico deve ser omitido")
	}
}

func TestRESTAPITextStatesAndValidationBounds(t *testing.T) {
	item := config.RESTAPIItemSpec{Mode: "state", OKValues: []string{"ready"}, WarnValues: []string{"degraded"}, CritValues: []string{"down"}}
	for _, tc := range []struct{ value, want string }{{"READY", "OK"}, {"degraded", "WARN"}, {"DOWN", "CRIT"}, {"unknown", "CRIT"}} {
		state, metric, _ := evaluateRESTAPIItem(item, tc.value)
		if state != tc.want || metric != nil {
			t.Errorf("state %q => %s metric=%v; want %s", tc.value, state, metric, tc.want)
		}
	}
	valid, err := validateRESTAPICheck(validRESTAPISpec())
	if err != nil || len(valid.Items) != 1 {
		t.Fatalf("spec REST válido rejeitado: %v", err)
	}
	invalids := []func(*config.RESTAPICheckSpec){
		func(s *config.RESTAPICheckSpec) { s.Path = "/health?token=secret" },
		func(s *config.RESTAPICheckSpec) { s.AllowedHosts = []string{"example.net"} },
		func(s *config.RESTAPICheckSpec) { s.Items[0].JSONPointer = "/value~2bad" },
		func(s *config.RESTAPICheckSpec) { s.Items[0].Warn = 90; s.Items[0].Crit = 70 },
		func(s *config.RESTAPICheckSpec) { s.Items[0].Warn = math.NaN() },
		func(s *config.RESTAPICheckSpec) { s.Items[0].Name = "CPU"; s.Items = append(s.Items, s.Items[0]) },
	}
	for i, mutate := range invalids {
		spec := validRESTAPISpec()
		mutate(&spec)
		if _, err := validateRESTAPICheck(spec); err == nil {
			t.Errorf("caso inseguro %d aceito", i)
		}
	}
}

func TestRESTAPIFailureProducesIndependentCriticalResults(t *testing.T) {
	spec := validRESTAPISpec()
	spec.Items = append(spec.Items, config.RESTAPIItemSpec{Name: "State", JSONPointer: "/status", Mode: "state"})
	results := restAPIFailureResults(spec, "endpoint unavailable")
	if len(results) != 2 || results[0].Status != "CRIT" || results[1].Status != "CRIT" || results[0].Name == results[1].Name {
		t.Fatalf("falha precisa gerar uma checagem CRIT separada por item: %#v", results)
	}
}

func TestResolveRESTAPIIPsBlocksCarrierGradeNAT(t *testing.T) {
	for _, host := range []string{"100.64.0.1", "100.127.255.254"} {
		if _, err := resolveRESTAPIIPs(context.Background(), host, true); err == nil {
			t.Errorf("CGNAT address %s accepted", host)
		}
	}
}

func TestRESTAPIFailureSummaryExposesOnlyHTTPStatus(t *testing.T) {
	spec := validRESTAPISpec()
	results := restAPIFailureResults(spec, "endpoint retornou HTTP 401")
	if len(results) != 1 || !strings.Contains(results[0].Summary, "HTTP 401") {
		t.Fatalf("status HTTP útil ausente: %#v", results)
	}
	for _, secret := range []string{"token", "secret", "https://", "api.example.net"} {
		if strings.Contains(strings.ToLower(results[0].Summary), secret) {
			t.Fatalf("sumário expôs dado sensível %q: %q", secret, results[0].Summary)
		}
	}
}
