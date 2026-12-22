// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package transport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"synapse-agent/internal/config"
)

func TestDownloadAgentUpdateValidatesPinnedArtifact(t *testing.T) {
	binary := []byte("fake-but-hash-verified-agent-release")
	digest := sha256.Sum256(binary)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wantPath := "/api/agent/v1/releases/9.8.7/" + runtime.GOOS + "/" + runtime.GOARCH
		if r.URL.Path != wantPath {
			t.Errorf("unexpected release path: %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(binary)
	}))
	defer server.Close()
	client := testTLSClient(t, server)
	update := &AgentUpdate{
		Version:      "9.8.7",
		ArtifactPath: "/api/agent/v1/releases/9.8.7/" + runtime.GOOS + "/" + runtime.GOARCH,
		SHA256:       hex.EncodeToString(digest[:]),
		Size:         int64(len(binary)),
	}
	got, err := client.DownloadAgentUpdate(context.Background(), update)
	if err != nil {
		t.Fatalf("DownloadAgentUpdate: %v", err)
	}
	if string(got) != string(binary) {
		t.Fatalf("download mismatch: got %q", got)
	}
}

func TestDownloadAgentUpdateRejectsUnpinnedPathAndHashMismatch(t *testing.T) {
	binary := []byte("release")
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(binary)
	}))
	defer server.Close()
	client := testTLSClient(t, server)
	update := &AgentUpdate{
		Version:      "9.8.7",
		ArtifactPath: "/api/agent/v1/releases/9.8.7/" + runtime.GOOS + "/" + runtime.GOARCH,
		SHA256:       "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Size:         int64(len(binary)),
	}
	if _, err := client.DownloadAgentUpdate(context.Background(), update); err == nil {
		t.Fatal("expected hash mismatch to reject the artifact")
	}
	update.ArtifactPath = "/api/agent/v1/releases/9.8.7/../../admin"
	if _, err := client.DownloadAgentUpdate(context.Background(), update); err == nil {
		t.Fatal("expected unpinned artifact path to be rejected")
	}
}

func testTLSClient(t *testing.T, server *httptest.Server) *Client {
	t.Helper()
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, pemBytes, 0600); err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(&config.Config{ServerURL: server.URL, CACertPath: caPath})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

func TestNewClientRequiresHTTPSAndVerifiedTLS(t *testing.T) {
	for _, cfg := range []*config.Config{
		{ServerURL: "http://127.0.0.1:8080"},
		{ServerURL: "https://example.test", InsecureSkipVerify: true},
	} {
		if _, err := NewClient(cfg); err == nil {
			t.Fatalf("expected config to be rejected: %+v", cfg)
		}
	}
	client := &Client{BaseURL: "http://127.0.0.1", HTTPClient: http.DefaultClient}
	if _, err := client.Enroll(context.Background(), &config.Config{}, "sensitive-token"); err == nil {
		t.Fatal("Enroll must reject HTTP before sending the token")
	}
}

func TestClientWithTimeoutAllowsDelayedResponseHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(40 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	base := &http.Client{Timeout: 10 * time.Millisecond}
	ingestClient := clientWithTimeout(base, 200*time.Millisecond)
	resp, err := ingestClient.Get(server.URL)
	if err != nil {
		t.Fatalf("request with extended ingest timeout failed: %v", err)
	}
	resp.Body.Close()
	if base.Timeout != 10*time.Millisecond {
		t.Fatalf("base client timeout was mutated: got %s", base.Timeout)
	}
	if ingestTimeout <= 20*time.Second {
		t.Fatalf("ingest timeout must exceed the previous 20s limit: %s", ingestTimeout)
	}
}

func TestIngestRejectsMissingServerSigningKeyBeforeRequest(t *testing.T) {
	requests := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	client := testTLSClient(t, server)
	cfg := &config.Config{
		AgentUUID: "agent", KeyGeneration: 1,
		SessionKeyB64:       "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		AgentEd25519PrivB64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
	}
	if _, err := client.Ingest(context.Background(), cfg, map[string]string{"hello": "world"}); err == nil {
		t.Fatal("Ingest accepted missing pinned server signing key")
	}
	if requests != 0 {
		t.Fatalf("Ingest sent request without server signing key: %d requests", requests)
	}
}
