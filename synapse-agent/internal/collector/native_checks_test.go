// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"

	"synapse-agent/internal/config"
)

func TestNativeSpecNormalizationAndJSONContract(t *testing.T) {
	b, err := normalizeBackup(config.BackupCheckSpec{Name: "\nBackup\x00 principal\n", Kind: " SYSTEMD_UNIT ", Target: "backup.service"})
	if err != nil || b.WarnHours != 26 || b.CritHours != 48 || b.Name != "Backup principal" {
		t.Fatalf("backup normalization: %+v %v", b, err)
	}
	c, err := normalizeCertificate(config.CertificateCheckSpec{Name: "web", Target: " EXAMPLE.COM. ", ServerName: "example.com"})
	if err != nil || c.Target != "example.com:443" || c.WarnDays != 14 || c.CritDays != 7 {
		t.Fatalf("certificate normalization: %+v %v", c, err)
	}
	p, err := normalizePing(config.PingCheckSpec{Name: "gw", Host: " LOCALHOST. "})
	if err != nil || p.Count != 4 || p.TimeoutMS != 2000 || p.WarnLoss != 20 || p.CritLoss != 50 || p.WarnRTTMS != 150 || p.CritRTTMS != 400 {
		t.Fatalf("ping normalization: %+v %v", p, err)
	}
	s, err := normalizeServiceList(config.ServiceListCheckSpec{Name: "lista", Services: []string{"ssh.service", " cron "}})
	if err != nil || s.Services[1] != "cron" || s.OS != "linux" {
		t.Fatalf("services normalization: %+v %v", s, err)
	}
	raw, err := json.Marshal(config.NativeChecks{Backup: []config.BackupCheckSpec{b}})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"backup"`, `"name"`, `"kind"`, `"target"`, `"path"`, `"warn_hours"`, `"crit_hours"`} {
		if !strings.Contains(string(raw), key) {
			t.Errorf("JSON field %s missing: %s", key, raw)
		}
	}
	raw, err = json.Marshal(config.NativeChecks{Ping: []config.PingCheckSpec{p}})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"ping"`, `"host"`, `"port"`, `"count"`, `"timeout_ms"`, `"warn_loss"`, `"crit_loss"`, `"warn_rtt_ms"`, `"crit_rtt_ms"`} {
		if !strings.Contains(string(raw), key) {
			t.Errorf("ping JSON field %s missing: %s", key, raw)
		}
	}
}
func TestNativeSpecSecurityAndLimits(t *testing.T) {
	for _, kind := range []string{"systemd_unit", "windows_task", "veeam"} {
		for _, target := range []string{"", "evil;rm -rf /", "bad/unit", "-h", "$(echo bad)", "x\x00y"} {
			if _, err := normalizeBackup(config.BackupCheckSpec{Kind: kind, Target: target}); err == nil {
				t.Errorf("accepted unsafe backup %q/%q", kind, target)
			}
		}
	}
	if _, err := normalizeBackup(config.BackupCheckSpec{Kind: "windows_task", Target: `\Microsoft\Windows\Backup Tasks (daily)`}); err != nil {
		t.Fatalf("scheduled task path rejected: %v", err)
	}
	for _, host := range []string{"localhost;whoami", "bad/host", "a b", "host$VAR", "-bad", "bad..name"} {
		if _, err := normalizePing(config.PingCheckSpec{Host: host}); err == nil {
			t.Errorf("accepted host %q", host)
		}
	}
	if _, err := normalizeBackup(config.BackupCheckSpec{Kind: "systemd_unit", Target: "backup.service", WarnHours: 50, CritHours: 20}); err == nil {
		t.Fatal("inverted thresholds accepted")
	}
	if _, err := normalizePing(config.PingCheckSpec{Host: "localhost", Count: 11}); err == nil {
		t.Fatal("ping count above max accepted")
	}
	if _, err := normalizePing(config.PingCheckSpec{Host: "localhost", TimeoutMS: 5001}); err == nil {
		t.Fatal("ping timeout above max accepted")
	}
	services := make([]string, 65)
	for i := range services {
		services[i] = fmt.Sprintf("svc-%d", i)
	}
	if _, err := normalizeServiceList(config.ServiceListCheckSpec{Services: services}); err == nil {
		t.Fatal("service list above max accepted")
	}
	if _, err := normalizeServiceList(config.ServiceListCheckSpec{Services: []string{"cron", "cron"}}); err == nil {
		t.Fatal("duplicate services accepted")
	}
	name := nativeSanitizeName(strings.Repeat("á", 100))
	if len(name) > 80 || len([]rune(name)) != 40 {
		t.Fatalf("long name not sanitized: %d", len(name))
	}
	for _, r := range name {
		if !unicode.IsPrint(r) || unicode.IsControl(r) {
			t.Fatal("unprintable name retained")
		}
	}
}
func testCertificate(t *testing.T, notAfter time.Time) (*x509.Certificate, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Synapse Test Issuer"}, DNSNames: []string{"localhost", "example.test"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, &x509.Certificate{Subject: pkix.Name{CommonName: "Synapse Test Issuer"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, der
}
func TestCertificateDaysLeftEvaluation(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	cert, _ := testCertificate(t, now.Add(30*24*time.Hour))
	got := evaluateCertificate("web", []*x509.Certificate{cert}, nil, true, now, 14, 7)
	if got.Status != "OK" || len(got.Metrics) != 1 || got.Metrics[0].Value != 30 || got.Metrics[0].Dir != MetricDirMin {
		t.Fatalf("30-day cert: %+v", got)
	}
	if !strings.Contains(got.Summary, "Synapse Test Issuer") || !strings.Contains(got.Summary, "3 SAN") {
		t.Fatalf("missing certificate summary: %s", got.Summary)
	}
	cert2 := *cert
	cert2.NotAfter = now.Add(10 * 24 * time.Hour)
	if got := evaluateCertificate("web", []*x509.Certificate{cert, &cert2}, nil, true, now, 14, 7); got.Status != "WARN" || got.Metrics[0].Value != 10 {
		t.Fatalf("intermediate not evaluated: %+v", got)
	}
	cert2.NotAfter = now.Add(3 * 24 * time.Hour)
	if got := evaluateCertificate("web", []*x509.Certificate{cert, &cert2}, nil, true, now, 14, 7); got.Status != "CRIT" || got.Metrics[0].Value != 3 {
		t.Fatalf("critical expiry not evaluated: %+v", got)
	}
	if got := evaluateCertificate("web", []*x509.Certificate{cert}, nil, false, now, 14, 7); got.Status != "CRIT" {
		t.Fatal("handshake failure must be CRIT")
	}
	cert.NotAfter = now.Add(-time.Hour)
	if got := evaluateCertificate("web", []*x509.Certificate{cert}, nil, true, now, 14, 7); got.Status != "CRIT" || got.Metrics[0].Value > 0 {
		t.Fatal("expired cert must be CRIT with negative days")
	}
	if got := evaluateCertificate("web", nil, nil, false, now, 14, 7); got.Status != "CRIT" || len(got.Metrics) != 0 {
		t.Fatal("missing certificate must not have days metric")
	}
}
func TestNativePingTCPModeLocalListener(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	stop := make(chan struct{})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
			if len(stop) > 0 {
				return
			}
		}
	}()
	defer close(stop)
	s, err := normalizePing(config.PingCheckSpec{Name: "loop", Host: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port, Count: 4, TimeoutMS: 1000})
	if err != nil {
		t.Fatal(err)
	}
	samples, err := tcpPing(context.Background(), s, s.Port)
	if err != nil || len(samples) != 4 {
		t.Fatalf("TCP ping samples=%v err=%v", samples, err)
	}
	got := evaluatePing(s, samples, 4, false, nil)
	if got.Status != "OK" || got.Metrics[0].Value != 0 || len(got.Metrics) != 2 || !strings.Contains(got.Summary, "Jitter") {
		t.Fatalf("TCP ping evaluation: %+v", got)
	}
	got = evaluatePing(s, []float64{500, 900}, 4, false, nil)
	if got.Status != "CRIT" || got.Metrics[0].Value != 50 || got.Metrics[1].Value != 900 {
		t.Fatalf("TCP thresholds ignored: %+v", got)
	}
}
func TestNativeBackupPathMtimeAndRecursiveDepthOne(t *testing.T) {
	root := t.TempDir()
	now := time.Now()
	file := filepath.Join(root, "backup.tar")
	if err := os.WriteFile(file, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	last := now.Add(-30 * time.Hour)
	if err := os.Chtimes(file, last, last); err != nil {
		t.Fatal(err)
	}
	got, err := newestBackupMtime(root, false, now)
	if err != nil || got.Unix() != last.Unix() {
		t.Fatalf("nonrecursive mtime=%v err=%v", got, err)
	}
	child := filepath.Join(root, "child")
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	recent := filepath.Join(child, "new.tar")
	if err := os.WriteFile(recent, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	deeper := filepath.Join(child, "deeper")
	if err := os.Mkdir(deeper, 0700); err != nil {
		t.Fatal(err)
	}
	ignored := filepath.Join(deeper, "ignored")
	if err := os.WriteFile(ignored, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(ignored, last, last); err != nil {
		t.Fatal(err)
	}
	if got, err = newestBackupMtime(root, false, now); err != nil || !got.Equal(last) {
		t.Fatal("nonrecursive mode included child")
	}
	got, err = newestBackupMtime(root, true, now)
	if err != nil || time.Since(got) > time.Minute {
		t.Fatalf("recursive depth 1 missing child: %v %v", got, err)
	}
	if got.UnixNano() == mustMtime(t, ignored).UnixNano() {
		t.Fatal("recursive walk exceeded depth 1")
	}
	r, ok := evaluateBackup("daily", now, last, 26, 48)
	if !ok || r.Status != "WARN" || r.Metrics[0].Value != 30 || r.Metrics[0].Name != "last_backup_hours" {
		t.Fatalf("backup WARN evaluation: %+v", r)
	}
	r, _ = evaluateBackup("daily", now, time.Time{}, 26, 48)
	if r.Status != "CRIT" || r.Metrics[0].Value != 999 {
		t.Fatal("never-executed backup not CRIT999")
	}
	if _, err := newestBackupMtime(filepath.Join(root, "missing"), false, now); err == nil {
		t.Fatal("missing backup path accepted")
	}
}
func mustMtime(t *testing.T, path string) time.Time {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.ModTime()
}
func TestNativeSystemctlActiveParsing(t *testing.T) {
	for _, test := range []struct {
		input, state string
		active       bool
	}{{"active\n", "active", true}, {"inactive\n", "inactive", false}, {"failed\n", "failed", false}, {"unknown\n", "unknown", false}, {"activating\n", "activating", false}, {"", "", false}} {
		state, active := parseSystemctlActive(test.input)
		if state != test.state || active != test.active {
			t.Errorf("parse %q = %q/%v", test.input, state, active)
		}
	}
}
func TestNativeCacheRespectsConfigurationAndExpiry(t *testing.T) {
	nativeCache.Lock()
	nativeCache.at = time.Time{}
	nativeCache.entries = nil
	nativeCache.Unlock()
	spec := config.NativeChecks{Backup: []config.BackupCheckSpec{{Name: "mtime", Kind: "path", Path: t.TempDir()}}}
	first := CollectNativeChecks(context.Background(), spec)
	spec.Backup[0].Path = t.TempDir()
	second := CollectNativeChecks(context.Background(), spec)
	if len(first) != 1 || len(second) != 1 || first[0].Status != "UNKNOWN" || second[0].Status != "UNKNOWN" {
		t.Fatal("missing backup path must remain UNKNOWN")
	}
	root := t.TempDir()
	file := filepath.Join(root, "backup.tar")
	if err := os.WriteFile(file, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(file, old, old); err != nil {
		t.Fatal(err)
	}
	spec.Backup[0].Path = root
	before := CollectNativeChecks(context.Background(), spec)
	if before[0].Status != "OK" {
		t.Fatalf("valid backup: %+v", before)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	cached := CollectNativeChecks(context.Background(), spec)
	if cached[0].Status != "OK" {
		t.Fatal("5-minute cache did not retain result")
	}
	nativeCache.Lock()
	nativeCache.at = time.Now().Add(-6 * time.Minute)
	nativeCache.Unlock()
	after := CollectNativeChecks(context.Background(), spec)
	if after[0].Status != "UNKNOWN" {
		t.Fatal("expired cache did not refresh")
	}
}
