// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"synapse-agent/internal/config"
)

const (
	maxNativeChecks   = 16
	maxNativeServices = 64
	nativeBudget      = 14 * time.Second
)

var errNativeMissing = errors.New("não encontrado")
var nativeSlots = make(chan struct{}, 8)
var nativeCache = struct {
	sync.Mutex
	at      time.Time
	entries map[string]nativeCachedResult
}{}

type nativeCachedResult struct {
	spec   any
	result PluginResult
}

func nativeResult(name, status, summary string) PluginResult {
	return PluginResult{Name: name, Status: status, Summary: summary, Source: "builtin_synapse"}
}
func nativeSanitizeName(s string) string {
	s = strings.TrimSpace(strings.ToValidUTF8(s, ""))
	var b strings.Builder
	space := false
	for _, r := range s {
		if unicode.IsPrint(r) {
			if unicode.IsSpace(r) {
				space = b.Len() > 0
				continue
			}
			if space {
				b.WriteByte(' ')
				space = false
			}
			if b.Len()+utf8.RuneLen(r) <= 80 {
				b.WriteRune(r)
			}
		}
	}
	if b.Len() == 0 {
		return "sem nome"
	}
	return b.String()
}
func nativeName(s string, suffix string) string { return suffix + nativeSanitizeName(s) }
func nativeThresholds(w, c float64, dw, dc float64) (float64, float64, error) {
	if math.IsNaN(w) || math.IsInf(w, 0) || math.IsNaN(c) || math.IsInf(c, 0) || w < 0 || c < 0 || w > c {
		return 0, 0, errors.New("limiares inválidos")
	}
	if w == 0 {
		w = dw
	}
	if c == 0 {
		c = dc
	}
	return w, c, nil
}
func nativeControlFree(s string) bool {
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) || !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}
func nativeTarget(s string, allowSpace bool) bool {
	if strings.TrimSpace(s) == "" || len(s) > 512 || strings.HasPrefix(strings.TrimSpace(s), "-") || !nativeControlFree(s) || strings.ContainsRune(s, '\x00') {
		return false
	}
	for _, r := range s {
		if strings.ContainsRune("&|;$/'\"`<>", r) || (!allowSpace && unicode.IsSpace(r)) {
			return false
		}
	}
	return true
}
func nativeServiceName(s string) bool {
	return nativeTarget(s, false) && !strings.ContainsAny(s, "\\:@")
}
func nativeHost(s string) (string, error) {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if s == "" || len(s) > 253 || !nativeControlFree(s) || strings.ContainsAny(s, "/\\ &|;$%'\"`<>[]") {
		return "", errors.New("host inválido")
	}
	if net.ParseIP(s) != nil {
		return s, nil
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", errors.New("host inválido")
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", errors.New("host inválido")
			}
		}
	}
	return s, nil
}
func normalizeBackup(s config.BackupCheckSpec) (config.BackupCheckSpec, error) {
	s.Name = nativeSanitizeName(s.Name)
	s.Kind = strings.ToLower(strings.TrimSpace(s.Kind))
	s.Target = strings.TrimSpace(s.Target)
	s.Path = strings.TrimSpace(s.Path)
	var err error
	s.WarnHours, s.CritHours, err = nativeThresholds(s.WarnHours, s.CritHours, 26, 48)
	switch s.Kind {
	case "systemd_unit", "windows_task", "veeam":
		if !nativeTarget(s.Target, s.Kind != "systemd_unit") || s.Kind == "veeam" && strings.ContainsRune(s.Target, '\\') {
			return s, errors.New("alvo de backup inválido")
		}
		if s.Kind == "systemd_unit" && !nativeServiceName(s.Target) {
			return s, errors.New("unidade systemd inválida")
		}
	case "path":
		if s.Path == "" || !nativeControlFree(s.Path) || strings.ContainsRune(s.Path, '\x00') {
			return s, errors.New("diretório de backup inválido")
		}
		s.Path = filepath.Clean(s.Path)
	default:
		return s, errors.New("tipo de backup não suportado")
	}
	return s, err
}
func normalizeCertificate(s config.CertificateCheckSpec) (config.CertificateCheckSpec, error) {
	s.Name = nativeSanitizeName(s.Name)
	s.Target = strings.TrimSpace(s.Target)
	s.ServerName = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s.ServerName)), ".")
	var err error
	s.WarnDays, s.CritDays, err = nativeThresholds(s.WarnDays, s.CritDays, 14, 7)
	if err != nil {
		return s, err
	}
	if filepath.IsAbs(s.Target) || strings.Contains(s.Target, "/") || len(s.Target) >= 3 && s.Target[1] == ':' && s.Target[2] == '\\' {
		if !nativeControlFree(s.Target) || strings.ContainsRune(s.Target, '\x00') {
			return s, errors.New("arquivo PEM inválido")
		}
		s.Target = filepath.Clean(s.Target)
	} else {
		host, port, err := net.SplitHostPort(s.Target)
		if err != nil {
			host, port = s.Target, "443"
		}
		host, err = nativeHost(host)
		if err != nil {
			return s, err
		}
		if _, err = strconv.Atoi(port); err != nil || port == "0" {
			return s, errors.New("porta TLS inválida")
		}
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return s, errors.New("porta TLS inválida")
		}
		s.Target = net.JoinHostPort(host, port)
	}
	if s.ServerName != "" {
		if _, err := nativeHost(s.ServerName); err != nil {
			return s, errors.New("server_name inválido")
		}
	}
	return s, nil
}
func normalizePing(s config.PingCheckSpec) (config.PingCheckSpec, error) {
	s.Name = nativeSanitizeName(s.Name)
	host, err := nativeHost(s.Host)
	if err != nil {
		return s, err
	}
	s.Host = host
	if s.Port < 0 || s.Port > 65535 {
		return s, errors.New("porta ping inválida")
	}
	if s.Count == 0 {
		s.Count = 4
	}
	if s.Count < 1 || s.Count > 10 {
		return s, errors.New("contagem ping inválida")
	}
	if s.TimeoutMS == 0 {
		s.TimeoutMS = 2000
	}
	if s.TimeoutMS < 100 || s.TimeoutMS > 5000 {
		return s, errors.New("timeout ping inválido")
	}
	s.WarnLoss, s.CritLoss, err = nativeThresholds(s.WarnLoss, s.CritLoss, 20, 50)
	if err != nil {
		return s, err
	}
	s.WarnRTTMS, s.CritRTTMS, err = nativeThresholds(s.WarnRTTMS, s.CritRTTMS, 150, 400)
	if s.CritLoss > 100 || s.CritRTTMS > 10000 {
		return s, errors.New("limiar ping inválido")
	}
	return s, err
}
func normalizeServiceList(s config.ServiceListCheckSpec) (config.ServiceListCheckSpec, error) {
	s.Name = nativeSanitizeName(s.Name)
	s.OS = strings.ToLower(strings.TrimSpace(s.OS))
	if s.OS == "" {
		s.OS = runtime.GOOS
	}
	if s.OS != "linux" && s.OS != "windows" {
		return s, errors.New("SO de serviços inválido")
	}
	if len(s.Services) == 0 || len(s.Services) > maxNativeServices {
		return s, errors.New("lista de serviços inválida")
	}
	s.Services = append([]string(nil), s.Services...)
	seen := map[string]bool{}
	for i, n := range s.Services {
		n = strings.TrimSpace(n)
		if !nativeServiceName(n) || seen[strings.ToLower(n)] {
			return s, errors.New("serviço inválido ou duplicado")
		}
		seen[strings.ToLower(n)] = true
		s.Services[i] = n
	}
	return s, nil
}
func nativeCommand(ctx context.Context, timeout time.Duration, name string, args ...string) (string, bool, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return "", false, err
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, path, args...)
	cmd.Stdin = nil
	var out cappedOutput
	cmd.Stdout = &out
	cmd.Stderr = &out
	err = cmd.Run()
	if out.overflow {
		return "", true, errPlatformOutputTooLarge
	}
	return string(out.data), true, err
}
func nativeParseTime(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "/Date(") {
		number := strings.TrimPrefix(raw, "/Date(")
		if offset := strings.IndexAny(number, ")+-"); offset >= 0 {
			number = number[:offset]
		}
		if milliseconds, err := strconv.ParseInt(number, 10, 64); err == nil {
			return time.UnixMilli(milliseconds), nil
		}
	}
	if len(raw) >= 6 && (raw[len(raw)-3] == '+' || raw[len(raw)-3] == '-') {
		raw = raw[:len(raw)-2] + raw[len(raw)-2:] + "00"
	}
	if raw == "" || raw == "-" || raw == "n/a" || strings.HasPrefix(raw, "1601-01-01") {
		return time.Time{}, errNativeMissing
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05 -0700", "2006-01-02 15:04:05 MST", "2006-01-02 15:04:05", "Mon 2006-01-02 15:04:05 MST"} {
		if t, err := time.ParseInLocation(layout, raw, time.Local); err == nil {
			return t, nil
		}
	}
	return time.Time{}, errors.New("data de execução indisponível")
}
func evaluateBackup(name string, now, last time.Time, warn, crit float64) (PluginResult, bool) {
	r := nativeResult(name, "CRIT", fmt.Sprintf("Backup nunca executado (%.0f h)", 999.0))
	v := 999.0
	ok := !last.IsZero()
	if ok {
		v = round2(now.Sub(last).Hours())
		if v < 0 {
			v = 0
		}
		r.Status = "OK"
		r.Summary = fmt.Sprintf("Último backup: %.1f h atrás", v)
		if v >= crit {
			r.Status = "CRIT"
		} else if v >= warn {
			r.Status = "WARN"
		}
	}
	r.Metrics = []PluginMetric{{Name: "last_backup_hours", Value: v, Unit: "h", Dir: MetricDirMax}}
	return r, ok
}
func newestBackupMtime(path string, recursive bool, now time.Time) (time.Time, error) {
	var newest time.Time
	count := 0
	add := func(p string, info os.FileInfo) error {
		if info.Mode().IsRegular() {
			count++
			if newest.IsZero() || info.ModTime().After(newest) {
				newest = info.ModTime()
			}
		}
		return nil
	}
	if !recursive {
		entries, err := os.ReadDir(path)
		if err != nil {
			return newest, err
		}
		for _, e := range entries {
			if e.Type()&os.ModeSymlink != 0 {
				continue
			}
			info, err := e.Info()
			if err != nil {
				return newest, err
			}
			if err = add(filepath.Join(path, e.Name()), info); err != nil {
				return newest, err
			}
		}
	} else {
		entries, err := os.ReadDir(path)
		if err != nil {
			return newest, err
		}
		for _, e := range entries {
			p := filepath.Join(path, e.Name())
			if e.Type()&os.ModeSymlink != 0 {
				continue
			}
			info, infoErr := e.Info()
			if infoErr != nil {
				return newest, infoErr
			}
			if err = add(p, info); err != nil {
				return newest, err
			}
			if e.IsDir() && e.Type()&os.ModeSymlink == 0 {
				children, err := os.ReadDir(p)
				if err != nil {
					return newest, err
				}
				for _, c := range children {
					if c.Type()&os.ModeSymlink != 0 || c.IsDir() {
						continue
					}
					info, err := c.Info()
					if err != nil {
						return newest, err
					}
					if err = add(filepath.Join(p, c.Name()), info); err != nil {
						return newest, err
					}
				}
			}
		}
	}
	if count == 0 {
		return time.Time{}, errNativeMissing
	}
	return newest, nil
}
func evaluateCertificate(host string, chain []*x509.Certificate, verifyErr error, handshake bool, now time.Time, warn, crit float64) PluginResult {
	name := nativeName(host, "Synapse: Certificado TLS: ")
	r := nativeResult(name, "CRIT", "Certificado ausente ou handshake TLS falhou")
	w := warn
	c := crit
	if len(chain) == 0 {
		return r
	}
	leaf := chain[0]
	expiry := leaf.NotAfter
	for _, cert := range chain[1:] {
		if cert.NotAfter.Before(expiry) {
			expiry = cert.NotAfter
		}
	}
	days := round2(expiry.Sub(now).Hours() / 24)
	issuer := leaf.Issuer.CommonName
	if issuer == "" {
		issuer = nativeSanitizeName(leaf.Issuer.String())
	}
	r.Metrics = []PluginMetric{{Name: "cert_days_left", Value: days, Unit: "d", Warn: &w, Crit: &c, Dir: MetricDirMin}}
	r.Status = "OK"
	r.Summary = fmt.Sprintf("Expira %s · %d SAN · %s", expiry.Format("02/01/2006"), len(leaf.DNSNames)+len(leaf.EmailAddresses)+len(leaf.IPAddresses)+len(leaf.URIs), issuer)
	if days <= crit || expiry.Before(now) || !handshake {
		r.Status = "CRIT"
	} else if days <= warn {
		r.Status = "WARN"
	}
	if !handshake {
		r.Summary = "Handshake TLS falhou"
	}
	if verifyErr != nil {
		r.Status = "CRIT"
		r.Summary = "Certificado inválido: " + nativeSanitizeName(verifyErr.Error())
	}
	return r
}
func evaluatePing(spec config.PingCheckSpec, samples []float64, attempts int, fallback bool, probeErr error) PluginResult {
	name := nativeName(spec.Name, "Synapse: Ping: ")
	r := nativeResult(name, "CRIT", "Destino inacessível")
	if probeErr != nil || attempts <= 0 {
		return r
	}
	if len(samples) == 0 {
		return r
	}
	loss := round2(float64(attempts-len(samples)) / float64(attempts) * 100)
	max := 0.0
	for _, v := range samples {
		if v > max {
			max = v
		}
	}
	jitter := 0.0
	for i := 1; i < len(samples); i++ {
		jitter += math.Abs(samples[i] - samples[i-1])
	}
	if len(samples) > 1 {
		jitter /= float64(len(samples) - 1)
	}
	w, c := spec.WarnLoss, spec.CritLoss
	rw, rc := spec.WarnRTTMS, spec.CritRTTMS
	if w == 0 {
		w = 20
	}
	if c == 0 {
		c = 50
	}
	if rw == 0 {
		rw = 150
	}
	if rc == 0 {
		rc = 400
	}
	r.Status = "OK"
	r.Summary = fmt.Sprintf("Perda %.0f%% · RTT máx %.1f ms · Jitter %.1f ms", loss, max, round2(jitter))
	if fallback {
		r.Summary = "ICMP indisponível; TCP: " + r.Summary
	}
	if loss >= c || max >= rc {
		r.Status = "CRIT"
	} else if loss >= w || max >= rw {
		r.Status = "WARN"
	}
	r.Metrics = []PluginMetric{{Name: "ping_loss_percent", Value: loss, Unit: "%", Warn: &w, Crit: &c, Dir: MetricDirMax}, {Name: "ping_rtt_ms", Value: round2(max), Unit: "ms", Warn: &rw, Crit: &rc, Dir: MetricDirMax}}
	return r
}
func tcpPing(ctx context.Context, s config.PingCheckSpec, port int) ([]float64, error) {
	samples := make([]float64, 0, s.Count)
	for i := 0; i < s.Count; i++ {
		if ctx.Err() != nil {
			return samples, ctx.Err()
		}
		start := time.Now()
		d := net.Dialer{Timeout: time.Duration(s.TimeoutMS) * time.Millisecond}
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(s.Host, strconv.Itoa(port)))
		if err == nil {
			conn.Close()
			samples = append(samples, round2(float64(time.Since(start).Microseconds())/1000))
		}
	}
	return samples, nil
}
func icmpPing(ctx context.Context, s config.PingCheckSpec) ([]float64, error) {
	network, address, protocol := "udp4", "0.0.0.0", 1
	if ip := net.ParseIP(s.Host); ip != nil && ip.To4() == nil {
		network, address, protocol = "udp6", "::", 58
	}
	pc, err := icmp.ListenPacket(network, address)
	if err != nil {
		return nil, err
	}
	defer pc.Close()
	samples := make([]float64, 0, s.Count)
	id := os.Getpid() & 0xffff
	for seq := 0; seq < s.Count; seq++ {
		if ctx.Err() != nil {
			return samples, ctx.Err()
		}
		msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Code: 0, Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte("synapse-agent")}}
		if protocol == 58 {
			msg.Type = ipv6.ICMPTypeEchoRequest
		}
		payload, err := msg.Marshal(nil)
		if err != nil {
			return samples, err
		}
		deadline := time.Now().Add(time.Duration(s.TimeoutMS) * time.Millisecond)
		if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
			deadline = ctxDeadline
		}
		if err = pc.SetWriteDeadline(deadline); err != nil {
			return samples, err
		}
		start := time.Now()
		_, err = pc.WriteTo(payload, &net.UDPAddr{IP: net.ParseIP(s.Host)})
		if err != nil {
			return samples, err
		}
		buf := make([]byte, 1500)
		for {
			if err = pc.SetReadDeadline(deadline); err != nil {
				return samples, err
			}
			n, src, err := pc.ReadFrom(buf)
			if err != nil {
				break
			}
			if !ipMatches(src, net.ParseIP(s.Host)) {
				continue
			}
			reply, err := icmp.ParseMessage(protocol, buf[:n])
			var expectedType any = ipv4.ICMPTypeEchoReply
			if protocol == 58 {
				expectedType = ipv6.ICMPTypeEchoReply
			}
			if err != nil || fmt.Sprint(reply.Type) != fmt.Sprint(expectedType) {
				continue
			}
			echo, ok := reply.Body.(*icmp.Echo)
			if !ok || echo.ID != id || echo.Seq != seq {
				continue
			}
			samples = append(samples, round2(float64(time.Since(start).Microseconds())/1000))
			break
		}
	}
	return samples, nil
}
func ipMatches(addr net.Addr, expected net.IP) bool {
	if u, ok := addr.(*net.UDPAddr); ok {
		return u.IP.Equal(expected)
	}
	return true
}
func pingNative(ctx context.Context, s config.PingCheckSpec) PluginResult {
	if s.Port > 0 {
		samples, err := tcpPing(ctx, s, s.Port)
		return evaluatePing(s, samples, s.Count, false, err)
	}
	samples, err := icmpPing(ctx, s)
	if err != nil {
		for _, port := range []int{80, 443} {
			samples, fallbackErr := tcpPing(ctx, s, port)
			if len(samples) > 0 {
				return evaluatePing(s, samples, s.Count, true, fallbackErr)
			}
		}
		r := nativeResult(nativeName(s.Name, "Synapse: Ping: "), "UNKNOWN", "ICMP indisponível; portas TCP 80/443 fechadas")
		return r
	}
	return evaluatePing(s, samples, s.Count, false, nil)
}
func certificateNative(ctx context.Context, s config.CertificateCheckSpec) PluginResult {
	now := time.Now()
	var chain []*x509.Certificate
	var verifyErr error
	if strings.HasSuffix(strings.ToLower(s.Target), ".pem") || filepath.IsAbs(s.Target) || strings.Contains(s.Target, "/") || len(s.Target) >= 3 && s.Target[1] == ':' && s.Target[2] == '\\' {
		f, err := os.Open(s.Target)
		if err != nil {
			return evaluateCertificate(s.Name, nil, err, false, now, s.WarnDays, s.CritDays)
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, 1024*1024+1))
		if err != nil || len(data) > 1024*1024 {
			return evaluateCertificate(s.Name, nil, errors.New("arquivo PEM inválido"), false, now, s.WarnDays, s.CritDays)
		}
		for len(data) > 0 {
			block, rest := pem.Decode(data)
			if block == nil {
				break
			}
			data = rest
			if block.Type == "CERTIFICATE" {
				cert, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					return evaluateCertificate(s.Name, nil, err, false, now, s.WarnDays, s.CritDays)
				}
				chain = append(chain, cert)
			}
		}
		if len(chain) == 0 {
			return evaluateCertificate(s.Name, nil, errors.New("PEM sem certificados"), false, now, s.WarnDays, s.CritDays)
		}
		return evaluateCertificate(s.Name, chain, nil, true, now, s.WarnDays, s.CritDays)
	}
	host, _, err := net.SplitHostPort(s.Target)
	if err != nil {
		host = s.Target
	}
	sni := s.ServerName
	if sni == "" && net.ParseIP(host) == nil {
		sni = host
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := tls.DialWithDialer(&d, "tcp", s.Target, &tls.Config{InsecureSkipVerify: true, ServerName: sni, VerifyConnection: func(cs tls.ConnectionState) error { chain = cs.PeerCertificates; return nil }})
	if err != nil {
		return evaluateCertificate(s.Name, chain, err, false, now, s.WarnDays, s.CritDays)
	}
	defer conn.Close()
	if len(chain) == 0 {
		return evaluateCertificate(s.Name, nil, errors.New("sem certificado"), false, now, s.WarnDays, s.CritDays)
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		return evaluateCertificate(s.Name, chain, err, true, now, s.WarnDays, s.CritDays)
	}
	opts := x509.VerifyOptions{DNSName: s.ServerName, Roots: roots, Intermediates: x509.NewCertPool()}
	if opts.DNSName == "" {
		opts.DNSName = host
	}
	for _, cert := range chain[1:] {
		opts.Intermediates.AddCert(cert)
	}
	_, verifyErr = chain[0].Verify(opts)
	return evaluateCertificate(s.Name, chain, verifyErr, true, now, s.WarnDays, s.CritDays)
}
func CollectNativeChecks(ctx context.Context, specs config.NativeChecks) []PluginResult {
	type job struct {
		key  string
		spec any
		run  func() PluginResult
	}
	jobs := make([]job, 0)
	for _, raw := range specs.Backup {
		if len(jobs) >= maxNativeChecks {
			break
		}
		s, err := normalizeBackup(raw)
		if err != nil {
			continue
		}
		ss := s
		jobs = append(jobs, job{key: "backup:" + nativeName(ss.Name, ""), spec: ss, run: func() PluginResult {
			if ss.Kind == "path" {
				now := time.Now()
				last, err := newestBackupMtime(ss.Path, ss.Recursive, now)
				if err != nil {
					return nativeResult(nativeName(ss.Name, "Synapse: Backup: "), "UNKNOWN", "Arquivos de backup indisponíveis")
				}
				r, _ := evaluateBackup(ss.Name, now, last, ss.WarnHours, ss.CritHours)
				return r
			}
			return backupNative(ctx, ss)
		}})
	}
	for _, raw := range specs.Certificates {
		if len(jobs) >= maxNativeChecks*2 {
			break
		}
		s, err := normalizeCertificate(raw)
		if err != nil {
			continue
		}
		ss := s
		jobs = append(jobs, job{key: "certificate:" + nativeName(ss.Name, ""), spec: ss, run: func() PluginResult { return certificateNative(ctx, ss) }})
	}
	for _, raw := range specs.Ping {
		if len(jobs) >= maxNativeChecks*3 {
			break
		}
		s, err := normalizePing(raw)
		if err != nil {
			continue
		}
		ss := s
		jobs = append(jobs, job{key: "ping:" + nativeName(ss.Name, ""), spec: ss, run: func() PluginResult { return pingNative(ctx, ss) }})
	}
	for _, raw := range specs.ServiceLists {
		if len(jobs) >= maxNativeChecks*4 {
			break
		}
		s, err := normalizeServiceList(raw)
		if err != nil {
			continue
		}
		ss := s
		jobs = append(jobs, job{key: "services:" + nativeName(ss.Name, ""), spec: ss, run: func() PluginResult { return serviceListNative(ctx, ss) }})
	}
	results := make([]PluginResult, len(jobs))
	nativeCache.Lock()
	expired := nativeCache.entries == nil || nativeCache.at.IsZero() || time.Since(nativeCache.at) >= 5*time.Minute
	if expired {
		nativeCache.entries = map[string]nativeCachedResult{}
	}
	old := nativeCache.entries
	nativeCache.Unlock()
	ctx, cancel := context.WithTimeout(ctx, nativeBudget)
	defer cancel()
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			nativeCache.Lock()
			cached, ok := old[j.key]
			nativeCache.Unlock()
			if ok && reflect.DeepEqual(cached.spec, j.spec) {
				results[i] = cached.result
				return
			}
			nativeSlots <- struct{}{}
			defer func() { <-nativeSlots }()
			results[i] = j.run()
		}()
	}
	wg.Wait()
	nativeCache.Lock()
	if expired {
		nativeCache.at = time.Now()
	}
	for i, j := range jobs {
		nativeCache.entries[j.key] = nativeCachedResult{spec: j.spec, result: results[i]}
	}
	nativeCache.Unlock()
	return results
}
func parseSystemctlActive(output string) (string, bool) {
	state := strings.ToLower(strings.TrimSpace(output))
	return state, state == "active"
}
func parseSCQueryState(output string) (string, bool) {
	for _, line := range strings.Split(output, "\n") {
		_, v, ok := strings.Cut(line, ":")
		if ok && strings.Contains(strings.ToUpper(line), "STATE") {
			fields := strings.Fields(v)
			if len(fields) > 0 && fields[0] == "4" {
				return "running", true
			}
			return "stopped", false
		}
	}
	return "unknown", false
}

type nativeServiceState struct {
	name, state string
	active      bool
}

func evaluateServiceList(spec config.ServiceListCheckSpec, states []nativeServiceState, toolAvailable bool) PluginResult {
	active := 0
	down := make([]string, 0)
	for _, service := range states {
		if service.active {
			active++
		} else if len(down) < 3 {
			down = append(down, nativeSanitizeName(service.name+" ("+service.state+")"))
		}
	}
	status := "OK"
	if active < len(states) {
		status = "CRIT"
	}
	warn, crit := 0.0, 1.0
	r := nativeResult(nativeName(spec.Name, "Synapse: Serviços: "), status, fmt.Sprintf("%d/%d ativos", active, len(states)))
	if len(down) > 0 {
		r.Summary += " · Inativos: " + strings.Join(down, ", ")
	}
	if !toolAvailable {
		r.Status = "UNKNOWN"
		r.Summary = "ferramenta de serviços indisponível; " + r.Summary
	}
	r.Metrics = []PluginMetric{{Name: "services_down", Value: float64(len(states) - active), Dir: MetricDirMax, Warn: &warn, Crit: &crit}}
	return r
}
func windowsTaskJSON(s string) string { return strings.ReplaceAll(s, "'", "''") }
