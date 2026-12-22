// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"synapse-agent/internal/config"
)

const (
	maxRESTAPICheckGroups = 8
	maxRESTAPIItems       = 16
	maxRESTAPIResponse    = 64 * 1024
	maxRESTAPIConcurrency = 4
)

var restAPISlots = make(chan struct{}, maxRESTAPIConcurrency)

type restAPIItemValue struct {
	value any
}

func validateRESTAPICheck(s config.RESTAPICheckSpec) (config.RESTAPICheckSpec, error) {
	s.Name = strings.TrimSpace(s.Name)
	s.Host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s.Host), "."))
	s.Path = strings.TrimSpace(s.Path)
	s.AuthType = strings.ToLower(strings.TrimSpace(s.AuthType))
	if s.Name == "" || len(s.Name) > 64 || s.Host == "" || len(s.Host) > 253 {
		return s, fmt.Errorf("invalid REST API name/host")
	}
	if strings.ContainsAny(s.Host, " /\\:@?#%\t\r\n") {
		return s, fmt.Errorf("invalid REST API host")
	}
	if net.ParseIP(s.Host) == nil {
		for _, label := range strings.Split(s.Host, ".") {
			if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return s, fmt.Errorf("invalid REST API DNS host")
			}
			for _, r := range label {
				if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
					return s, fmt.Errorf("invalid REST API DNS host")
				}
			}
		}
	}
	allowed := false
	for _, host := range s.AllowedHosts {
		if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(host), "."), s.Host) {
			allowed = true
		}
	}
	if !allowed {
		return s, fmt.Errorf("REST API host is not exactly allowlisted")
	}
	if s.Port == 0 {
		s.Port = 443
	}
	if s.Port < 1 || s.Port > 65535 || s.TimeoutSeconds < 1 || s.TimeoutSeconds > 10 {
		return s, fmt.Errorf("REST API port or timeout out of range")
	}
	if s.Path == "" {
		s.Path = "/"
	}
	if len(s.Path) > 512 || !strings.HasPrefix(s.Path, "/") || strings.HasPrefix(s.Path, "//") || strings.ContainsAny(s.Path, "\\\r\n#?") {
		return s, fmt.Errorf("invalid REST API relative path")
	}
	parsed, err := url.ParseRequestURI(s.Path)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || parsed.Fragment != "" || parsed.RawQuery != "" {
		return s, fmt.Errorf("invalid REST API relative path")
	}
	if len(s.Items) == 0 || len(s.Items) > maxRESTAPIItems {
		return s, fmt.Errorf("REST API must have 1–16 mapped response items")
	}
	s.AllowedHosts = []string{s.Host}
	summaryNames := map[string]bool{}
	for i := range s.Items {
		item := &s.Items[i]
		item.Name = strings.TrimSpace(item.Name)
		item.JSONPointer = strings.TrimSpace(item.JSONPointer)
		item.Mode = strings.ToLower(strings.TrimSpace(item.Mode))
		item.Direction = strings.ToLower(strings.TrimSpace(item.Direction))
		item.Unit = strings.TrimSpace(item.Unit)
		if item.Name == "" || len(item.Name) > 64 || strings.ContainsAny(item.Name, "\r\n") || summaryNames[strings.ToLower(item.Name)] {
			return s, fmt.Errorf("REST API item name is empty, duplicated or too long")
		}
		summaryNames[strings.ToLower(item.Name)] = true
		if !validRESTJSONPointer(item.JSONPointer) {
			return s, fmt.Errorf("REST API JSON Pointer must be an absolute pointer of at most 256 characters")
		}
		if len(item.Unit) > 16 || strings.ContainsAny(item.Unit, "\r\n") {
			return s, fmt.Errorf("invalid REST API metric unit")
		}
		switch item.Mode {
		case "number":
			if math.IsNaN(item.Warn) || math.IsInf(item.Warn, 0) || math.IsNaN(item.Crit) || math.IsInf(item.Crit, 0) {
				return s, fmt.Errorf("REST API numeric thresholds must be finite")
			}
			switch item.Direction {
			case "higher_is_worse":
				if item.Warn > item.Crit {
					return s, fmt.Errorf("for higher-is-worse, WARN must be <= CRIT")
				}
			case "lower_is_worse":
				if item.Warn < item.Crit {
					return s, fmt.Errorf("for lower-is-worse, WARN must be >= CRIT")
				}
			default:
				return s, fmt.Errorf("unknown REST API threshold direction")
			}
		case "state":
			item.OKValues = cleanRESTStateValues(item.OKValues)
			item.WarnValues = cleanRESTStateValues(item.WarnValues)
			item.CritValues = cleanRESTStateValues(item.CritValues)
			if len(item.OKValues) == 0 || len(item.WarnValues) == 0 || len(item.CritValues) == 0 || restStateValuesOverlap(item.OKValues, item.WarnValues, item.CritValues) {
				return s, fmt.Errorf("REST API text-state checks need distinct OK, WARN and CRIT values")
			}
		default:
			return s, fmt.Errorf("unknown REST API item mode")
		}
	}
	if len(s.Items) > maxRESTAPIItems {
		return s, fmt.Errorf("too many REST API items")
	}
	switch s.AuthType {
	case "", "none":
		s.AuthType = "none"
		s.Username, s.Password, s.Token = "", "", ""
	case "bearer":
		if len(s.Token) == 0 || len(s.Token) > 4096 || strings.ContainsAny(s.Token, "\r\n") {
			return s, fmt.Errorf("invalid REST API bearer token")
		}
		s.Username, s.Password = "", ""
	case "basic":
		if s.Username == "" || len(s.Username) > 256 || len(s.Password) == 0 || len(s.Password) > 4096 || strings.ContainsAny(s.Username+s.Password, "\r\n") {
			return s, fmt.Errorf("invalid REST API basic credentials")
		}
		s.Token = ""
	default:
		return s, fmt.Errorf("unsupported REST API auth type")
	}
	return s, nil
}

func validRESTJSONPointer(pointer string) bool {
	if pointer == "" || len(pointer) > 256 || !strings.HasPrefix(pointer, "/") || strings.ContainsAny(pointer, "\x00\r\n") {
		return false
	}
	for i := 0; i < len(pointer); i++ {
		if pointer[i] != '~' {
			continue
		}
		if i+1 >= len(pointer) || (pointer[i+1] != '0' && pointer[i+1] != '1') {
			return false
		}
		i++
	}
	return true
}

func cleanRESTStateValues(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		key := strings.ToLower(value)
		if value == "" || len(value) > 128 || strings.ContainsAny(value, "\r\n") || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, value)
	}
	return out
}

func restStateValuesOverlap(groups ...[]string) bool {
	seen := map[string]bool{}
	for _, group := range groups {
		for _, value := range group {
			key := strings.ToLower(value)
			if seen[key] {
				return true
			}
			seen[key] = true
		}
	}
	return false
}

func resolveRESTAPIIPs(ctx context.Context, host string, allowPrivate bool) ([]net.IP, error) {
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		var err error
		ips, err = net.DefaultResolver.LookupIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("REST API DNS resolution failed")
		}
	}
	for _, ip := range ips {
		cgnat := &net.IPNet{IP: net.ParseIP("100.64.0.0").To4(), Mask: net.CIDRMask(10, 32)}
		if ip != nil && ip.To4() != nil && cgnat.Contains(ip) {
			return nil, fmt.Errorf("REST API resolved to a blocked address")
		}
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || ip.Equal(net.ParseIP("169.254.169.254")) {
			return nil, fmt.Errorf("REST API resolved to a blocked address")
		}
		if !allowPrivate && ip.IsPrivate() {
			return nil, fmt.Errorf("private REST API address requires explicit opt-in")
		}
		if !ip.IsGlobalUnicast() {
			return nil, fmt.Errorf("REST API resolved to a non-global address")
		}
	}
	return ips, nil
}

func runRESTAPIRequest(ctx context.Context, spec config.RESTAPICheckSpec) (map[string]any, int, error) {
	requestCtx, cancel := context.WithTimeout(ctx, time.Duration(spec.TimeoutSeconds)*time.Second)
	defer cancel()
	ips, err := resolveRESTAPIIPs(requestCtx, spec.Host, spec.AllowPrivate)
	if err != nil {
		return nil, 0, err
	}
	dialer := &net.Dialer{Timeout: time.Duration(spec.TimeoutSeconds) * time.Second}
	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, ServerName: spec.Host},
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			for _, ip := range ips {
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), strconv.Itoa(spec.Port)))
				if dialErr == nil {
					return conn, nil
				}
			}
			return nil, fmt.Errorf("REST API connection failed")
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Duration(spec.TimeoutSeconds) * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	parsedPath, err := url.ParseRequestURI(spec.Path)
	if err != nil || parsedPath.IsAbs() || parsedPath.Host != "" || parsedPath.Fragment != "" || parsedPath.RawQuery != "" {
		return nil, 0, fmt.Errorf("invalid REST API relative path")
	}
	u := url.URL{
		Scheme: "https", Host: net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port)),
		Path: parsedPath.Path, RawPath: parsedPath.RawPath, RawQuery: parsedPath.RawQuery,
	}
	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, 0, fmt.Errorf("invalid REST API request")
	}
	req.Header.Set("Accept", "application/json")
	switch spec.AuthType {
	case "bearer":
		req.Header.Set("Authorization", "Bearer "+spec.Token)
	case "basic":
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(spec.Username+":"+spec.Password)))
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("REST API request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, resp.StatusCode, fmt.Errorf("HTTP status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRESTAPIResponse+1))
	if err != nil || len(body) > maxRESTAPIResponse {
		return nil, resp.StatusCode, fmt.Errorf("REST API response exceeded the size limit")
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.UseNumber()
	var decoded any
	if err := decoder.Decode(&decoded); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("REST API returned invalid JSON")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return nil, resp.StatusCode, fmt.Errorf("REST API returned trailing data")
	}
	root, ok := decoded.(map[string]any)
	if !ok {
		return nil, resp.StatusCode, fmt.Errorf("REST API JSON root must be an object")
	}
	return root, resp.StatusCode, nil
}

func resolveJSONPointer(root any, pointer string) (any, bool) {
	if !strings.HasPrefix(pointer, "/") {
		return nil, false
	}
	current := root
	for _, raw := range strings.Split(pointer[1:], "/") {
		var token strings.Builder
		for i := 0; i < len(raw); i++ {
			if raw[i] != '~' {
				token.WriteByte(raw[i])
				continue
			}
			if i+1 >= len(raw) || (raw[i+1] != '0' && raw[i+1] != '1') {
				return nil, false
			}
			i++
			if raw[i] == '0' {
				token.WriteByte('~')
			} else {
				token.WriteByte('/')
			}
		}
		switch node := current.(type) {
		case map[string]any:
			current, _ = node[token.String()]
			if current == nil {
				return nil, false
			}
		case []any:
			idx, err := strconv.Atoi(token.String())
			if err != nil || idx < 0 || idx >= len(node) || strconv.Itoa(idx) != token.String() {
				return nil, false
			}
			current = node[idx]
		default:
			return nil, false
		}
	}
	return current, true
}

func evaluateRESTAPIItem(item config.RESTAPIItemSpec, raw any) (string, *float64, string) {
	if item.Mode == "number" {
		num, ok := raw.(json.Number)
		if !ok {
			return "CRIT", nil, "valor JSON ausente ou não numérico"
		}
		value, err := num.Float64()
		if err != nil || math.IsNaN(value) || math.IsInf(value, 0) {
			return "CRIT", nil, "valor JSON numérico inválido"
		}
		status := "OK"
		if item.Direction == "lower_is_worse" {
			if value <= item.Crit {
				status = "CRIT"
			} else if value <= item.Warn {
				status = "WARN"
			}
		} else {
			if value >= item.Crit {
				status = "CRIT"
			} else if value >= item.Warn {
				status = "WARN"
			}
		}
		return status, &value, fmt.Sprintf("%.6g %s", value, item.Unit)
	}
	text, ok := raw.(string)
	if !ok {
		return "CRIT", nil, "estado JSON ausente ou não textual"
	}
	for _, state := range item.OKValues {
		if strings.EqualFold(text, state) {
			return "OK", nil, "valor corresponde a OK"
		}
	}
	for _, state := range item.WarnValues {
		if strings.EqualFold(text, state) {
			return "WARN", nil, "valor corresponde a WARN"
		}
	}
	for _, state := range item.CritValues {
		if strings.EqualFold(text, state) {
			return "CRIT", nil, "valor corresponde a CRIT"
		}
	}
	return "CRIT", nil, "estado JSON não corresponde a OK/WARN/CRIT"
}

func restAPIFailureResults(spec config.RESTAPICheckSpec, reason string) []PluginResult {
	results := make([]PluginResult, 0, len(spec.Items))
	for _, item := range spec.Items {
		results = append(results, PluginResult{Name: "API REST: " + item.Name, Status: "CRIT", Summary: "Falha na consulta REST: " + reason, Source: "builtin_synapse_api"})
	}
	return results
}

func runRESTAPICheck(ctx context.Context, spec config.RESTAPICheckSpec) []PluginResult {
	clean, err := validateRESTAPICheck(spec)
	if err != nil {
		return restAPIFailureResults(spec, "configuração inválida")
	}
	root, httpStatus, err := runRESTAPIRequest(ctx, clean)
	if err != nil {
		reason := "endpoint indisponível ou resposta inválida"
		if httpStatus >= 100 && httpStatus <= 599 {
			reason = fmt.Sprintf("endpoint retornou HTTP %d", httpStatus)
		}
		return restAPIFailureResults(clean, reason)
	}
	results := make([]PluginResult, 0, len(clean.Items))
	for _, item := range clean.Items {
		raw, found := resolveJSONPointer(root, item.JSONPointer)
		if !found {
			results = append(results, PluginResult{Name: "API REST: " + item.Name, Status: "CRIT", Summary: "Campo JSON configurado não encontrado", Source: "builtin_synapse_api"})
			continue
		}
		status, value, description := evaluateRESTAPIItem(item, raw)
		result := PluginResult{Name: "API REST: " + item.Name, Status: status, Summary: description, Source: "builtin_synapse_api"}
		if value != nil {
			result.Metrics = []PluginMetric{{Name: "value", Value: *value, Unit: item.Unit}}
		}
		results = append(results, result)
	}
	return results
}

var checkExecutionGuard = struct {
	sync.Mutex
	locks map[string]chan struct{}
}{locks: make(map[string]chan struct{})}

func acquireCheckExecution(ctx context.Context, key string) (func(), bool) {
	checkExecutionGuard.Lock()
	lock := checkExecutionGuard.locks[key]
	if lock == nil {
		lock = make(chan struct{}, 1)
		checkExecutionGuard.locks[key] = lock
	}
	checkExecutionGuard.Unlock()
	select {
	case lock <- struct{}{}:
		return func() { <-lock }, true
	case <-ctx.Done():
		return nil, false
	}
}

func CollectRESTAPIChecks(ctx context.Context, specs []config.RESTAPICheckSpec) []PluginResult {
	if len(specs) > maxRESTAPICheckGroups {
		specs = specs[:maxRESTAPICheckGroups]
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	results := make([]PluginResult, 0, len(specs)*4)
	for _, spec := range specs {
		spec := spec
		select {
		case restAPISlots <- struct{}{}:
		case <-ctx.Done():
			mu.Lock()
			results = append(results, restAPIFailureResults(spec, "endpoint indisponível ou resposta inválida")...)
			mu.Unlock()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-restAPISlots }()
			unlock, acquired := acquireCheckExecution(ctx, fmt.Sprintf("rest:%#v", spec))
			if !acquired {
				return
			}
			checks := runRESTAPICheck(ctx, spec)
			unlock()
			mu.Lock()
			results = append(results, checks...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	return results
}
