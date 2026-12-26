// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"synapse-agent/internal/config"
	agentcrypto "synapse-agent/internal/crypto"
)

// ErrRevoked signals that the server revoked this agent's keys or bumped key_generation.
var ErrRevoked = errors.New("agente revogado ou chaves expiradas no servidor")

// ErrSeqResync signals that the server already accepted a higher replay-protection
// sequence (for example after a server database restore or a restored agent
// config). cfg.LastSeq was fast-forwarded to the server value; the caller may
// resend the current payload with the new sequence.
var ErrSeqResync = errors.New("sequência local atrasada em relação ao servidor; contador ressincronizado")

// ErrAlreadyApplied indica que o servidor já processou este envelope exato
// (reenvio idempotente após resposta perdida); não é uma falha.
var ErrAlreadyApplied = errors.New("envelope já aplicado pelo servidor")

// ClockSkewError reports that the server rejected the envelope timestamp because
// the agent clock differs from the server clock beyond the accepted tolerance.
type ClockSkewError struct {
	OffsetSeconds    int64
	ToleranceSeconds int64
}

func (e *ClockSkewError) Error() string {
	dir := "adiantado"
	if e.OffsetSeconds < 0 {
		dir = "atrasado"
	}
	abs := e.OffsetSeconds
	if abs < 0 {
		abs = -abs
	}
	return fmt.Sprintf(
		"relógio do agente %s %ds em relação ao servidor (tolerância ±%ds); sincronize o relógio do host (ex.: 'sudo timedatectl set-ntp true' / chrony / w32tm) e a telemetria volta automaticamente",
		dir, abs, e.ToleranceSeconds,
	)
}

// ingestRejection carries the non-secret diagnostics of a rejected ingest.
type ingestRejection struct {
	Error            string
	ServerLastSeq    int64
	HasServerLastSeq bool
	ServerTime       int64
	HasServerTime    bool
	ToleranceSeconds int64
}

func parseIngestRejection(body []byte) ingestRejection {
	rej := ingestRejection{Error: extractErrorMessage(body), ToleranceSeconds: 300}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return rej
	}
	if v, ok := m["server_last_seq"].(float64); ok && v >= 0 {
		rej.ServerLastSeq = int64(v)
		rej.HasServerLastSeq = true
	}
	if v, ok := m["server_time"].(float64); ok && v > 0 {
		rej.ServerTime = int64(v)
		rej.HasServerTime = true
	}
	if v, ok := m["tolerance_seconds"].(float64); ok && v > 0 {
		rej.ToleranceSeconds = int64(v)
	}
	return rej
}

// ServerPolicy is decrypted from the server's reply to /api/agent/v1/ingest.
type ServerPolicy struct {
	Accepted      bool   `json:"accepted"`
	OverallStatus string `json:"overall_status"`
	ServerTime    string `json:"server_time"`
	Config        struct {
		IntervalSeconds     int                       `json:"interval_seconds"`
		MonitoredServices   []string                  `json:"monitored_services"`
		MonitoredProcesses  []string                  `json:"monitored_processes"`
		SmartDevices        []string                  `json:"smart_devices"`
		SNMPEnabled         bool                      `json:"snmp_enabled"`
		SNMPTargets         []config.SNMPTarget       `json:"snmp_targets"`
		RemotePlugins       []config.RemotePluginSpec `json:"remote_plugins"`
		DisabledPluginNames []string                  `json:"disabled_plugin_names"`
		RESTAPIChecks       []config.RESTAPICheckSpec `json:"rest_api_checks"`
		NativeChecks        config.NativeChecks       `json:"native_checks"`
		SNMPTestRequest     *SNMPTestRequest          `json:"snmp_test_request"`
		AgentUpdate         *AgentUpdate              `json:"agent_update"`
		SCA                 *config.SCAPolicy         `json:"sca"`
	} `json:"config"`
}

// SNMPTestRequest is a one-shot diagnostic command carried by the encrypted policy.
type SNMPTestRequest struct {
	ID     string            `json:"id"`
	Target config.SNMPTarget `json:"target"`
}

// AgentUpdate is a fixed release asset requested by an administrator in the web UI.
type AgentUpdate struct {
	Version      string `json:"version"`
	ArtifactPath string `json:"artifact_path"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
}

// Client handles HTTPS push communication with agent_api.py.
type Client struct {
	BaseURL    string
	HTTPClient *http.Client
}

const ingestTimeout = 120 * time.Second

func clientWithTimeout(client *http.Client, timeout time.Duration) *http.Client {
	cloned := *client
	cloned.Timeout = timeout
	return &cloned
}

// NewClient constructs a transport client from Config.
func NewClient(cfg *config.Config) (*Client, error) {
	if cfg.InsecureSkipVerify {
		return nil, errors.New("verificação TLS ignorada não é permitida; remova insecure_skip_verify e use --ca-cert com a CA confiável")
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/")
	if err := validateHTTPSURL(base); err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(cfg.CACertPath) != "" {
		pemBytes, err := os.ReadFile(cfg.CACertPath)
		if err != nil {
			return nil, fmt.Errorf("falha ao ler certificado CA (%s): %w", cfg.CACertPath, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("certificado CA inválido em %s", cfg.CACertPath)
		}
		tlsCfg.RootCAs = pool
	}
	return &Client{
		BaseURL: base,
		HTTPClient: &http.Client{
			Timeout: 20 * time.Second,
			Transport: &http.Transport{
				Proxy:               http.ProxyFromEnvironment,
				TLSClientConfig:     tlsCfg,
				MaxIdleConns:        4,
				IdleConnTimeout:     90 * time.Second,
				TLSHandshakeTimeout: 10 * time.Second,
			},
		},
	}, nil
}

func validateHTTPSURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" || u.User != nil {
		return errors.New("server_url deve ser uma URL HTTPS válida (HTTP não é permitido); use HTTPS com certificado confiável ou --ca-cert para uma CA privada")
	}
	return nil
}

// DownloadAgentUpdate fetches only the pinned release route for this platform and verifies its signed-policy hash.
func (c *Client) DownloadAgentUpdate(ctx context.Context, update *AgentUpdate) ([]byte, error) {
	if err := validateHTTPSURL(c.BaseURL); err != nil {
		return nil, err
	}
	if update == nil || update.Version == "" || update.Size <= 0 || update.Size > 100*1024*1024 || len(update.SHA256) != 64 {
		return nil, errors.New("metadados de atualização inválidos")
	}
	expectedPath := fmt.Sprintf("/api/agent/v1/releases/%s/%s/%s", update.Version, runtime.GOOS, runtime.GOARCH)
	if update.ArtifactPath != expectedPath || strings.Contains(update.ArtifactPath, "..") || strings.ContainsAny(update.ArtifactPath, "?#") {
		return nil, errors.New("caminho do artefato de atualização não permitido")
	}
	if _, err := hex.DecodeString(update.SHA256); err != nil {
		return nil, errors.New("SHA-256 de atualização inválido")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+expectedPath, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("User-Agent", "synapse-agent/"+config.AgentVersion)
	client := clientWithTimeout(c.HTTPClient, 10*time.Minute)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("falha ao baixar atualização do servidor: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("servidor rejeitou o download da atualização (HTTP %d)", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, update.Size+1))
	if err != nil {
		return nil, fmt.Errorf("falha ao ler binário da atualização: %w", err)
	}
	if int64(len(data)) != update.Size {
		return nil, fmt.Errorf("tamanho do binário divergente: recebido %d, esperado %d", len(data), update.Size)
	}
	digest := sha256.Sum256(data)
	if !strings.EqualFold(hex.EncodeToString(digest[:]), update.SHA256) {
		return nil, errors.New("hash do binário de atualização não confere com a política assinada")
	}
	return data, nil
}

// Enroll performs first-connection asymmetric key negotiation and populates cfg in-memory.
func (c *Client) Enroll(ctx context.Context, cfg *config.Config, enrollmentToken string) (*agentcrypto.EnrollResponse, error) {
	if err := validateHTTPSURL(c.BaseURL); err != nil {
		return nil, err
	}
	id, err := agentcrypto.GenerateIdentity()
	if err != nil {
		return nil, err
	}
	reqPayload := map[string]any{
		"enrollment_token":  strings.TrimSpace(enrollmentToken),
		"agent_x25519_pub":  base64.StdEncoding.EncodeToString(id.X25519Pub),
		"agent_ed25519_pub": base64.StdEncoding.EncodeToString(id.Ed25519Pub),
		"interval_seconds":  cfg.IntervalSeconds,
		"agent_version":     config.AgentVersion,
		"os":                runtime.GOOS,
		"arch":              runtime.GOARCH,
	}
	bodyBytes, err := json.Marshal(reqPayload)
	if err != nil {
		return nil, err
	}
	var resp *http.Response
	var respBody []byte
	var sendErr error
	for attempt := 0; attempt < maxTransportAttempts; attempt++ {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/agent/v1/enroll", bytes.NewReader(bodyBytes))
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "synapse-agent/"+config.AgentVersion)
		resp, sendErr = c.HTTPClient.Do(req)
		if sendErr != nil {
			if attempt == maxTransportAttempts-1 || waitOrCancel(ctx, time.Duration(500<<uint(attempt))*time.Millisecond) != nil {
				break
			}
			continue
		}
		respBody, _ = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if retryableStatus(resp.StatusCode) && attempt < maxTransportAttempts-1 {
			if waitOrCancel(ctx, retryWait(attempt, resp.Header)) != nil {
				break
			}
			continue
		}
		break
	}
	if sendErr != nil {
		return nil, fmt.Errorf("erro de conexão no pareamento: %w", sendErr)
	}
	if resp == nil {
		return nil, fmt.Errorf("erro de conexão no pareamento: %w", ctx.Err())
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("servidor recusou pareamento (HTTP %d): %s", resp.StatusCode, extractErrorMessage(respBody))
	}

	var enrollResp agentcrypto.EnrollResponse
	if err := json.Unmarshal(respBody, &enrollResp); err != nil {
		return nil, fmt.Errorf("resposta de pareamento inválida: %w", err)
	}
	sessionKey, err := agentcrypto.VerifyAndDeriveEnroll(id, enrollmentToken, &enrollResp)
	if err != nil {
		return nil, err
	}

	cfg.AgentUUID = enrollResp.AgentUUID
	cfg.KeyGeneration = enrollResp.KeyGeneration
	cfg.KeyFingerprint = enrollResp.KeyFingerprint
	cfg.AgentX25519PrivB64 = base64.StdEncoding.EncodeToString(id.X25519Priv.Bytes())
	cfg.AgentX25519PubB64 = base64.StdEncoding.EncodeToString(id.X25519Pub)
	cfg.AgentEd25519PrivB64 = base64.StdEncoding.EncodeToString(id.Ed25519Priv)
	cfg.AgentEd25519PubB64 = base64.StdEncoding.EncodeToString(id.Ed25519Pub)
	cfg.ServerX25519PubB64 = enrollResp.ServerX25519Pub
	cfg.ServerEd25519PubB64 = enrollResp.ServerEd25519Pub
	cfg.SessionKeyB64 = base64.StdEncoding.EncodeToString(sessionKey)
	if enrollResp.IntervalSeconds > 0 {
		cfg.IntervalSeconds = enrollResp.IntervalSeconds
	}
	cfg.LastSeq = 0
	cfg.Revoked = false
	cfg.RevokedReason = ""
	return &enrollResp, nil
}

// Retry de transporte: o servidor pode responder 429/502/503/504 sob carga
// (fila de requisições cheia) ou a rede pode oscilar. O envelope assinado é
// reenviado idêntico; o servidor o trata como duplicata idempotente.
const maxTransportAttempts = 5

func retryableStatus(code int) bool {
	return code == http.StatusTooManyRequests || code == http.StatusBadGateway ||
		code == http.StatusServiceUnavailable || code == http.StatusGatewayTimeout
}

func retryWait(attempt int, header http.Header) time.Duration {
	wait := time.Duration(500<<uint(attempt)) * time.Millisecond
	if v := strings.TrimSpace(header.Get("Retry-After")); v != "" {
		if secs, err := strconv.Atoi(v); err == nil && secs >= 0 && secs <= 60 {
			wait = time.Duration(secs) * time.Second
		}
	}
	if wait > 30*time.Second {
		wait = 30 * time.Second
	}
	return wait
}

func waitOrCancel(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// Ingest encrypts, signs, and pushes a telemetry payload to the server, returning the decrypted policy reply.
func (c *Client) Ingest(ctx context.Context, cfg *config.Config, payload any) (*ServerPolicy, error) {
	if err := validateHTTPSURL(c.BaseURL); err != nil {
		return nil, err
	}
	if !cfg.IsEnrolled() {
		return nil, errors.New("agente não está pareado ou está revogado")
	}
	// Ingest is authenticated only when the server's enrollment-pinned key is present.
	// Never downgrade to encryption-only replies for legacy or corrupted configs.
	if strings.TrimSpace(cfg.ServerEd25519PubB64) == "" {
		return nil, errors.New("chave pública Ed25519 do servidor ausente; refaça o pareamento")
	}
	sessionKey, err := base64.StdEncoding.DecodeString(cfg.SessionKeyB64)
	if err != nil || len(sessionKey) != 32 {
		return nil, errors.New("session_key corrompida na configuração local")
	}
	edPrivRaw, err := base64.StdEncoding.DecodeString(cfg.AgentEd25519PrivB64)
	if err != nil || len(edPrivRaw) != ed25519.PrivateKeySize {
		return nil, errors.New("chave privada Ed25519 corrompida na configuração local")
	}

	plaintext, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	nextSeq := cfg.LastSeq + 1
	ts := time.Now().UTC().Unix()
	env, err := agentcrypto.SealEnvelope(
		cfg.AgentUUID,
		cfg.KeyGeneration,
		nextSeq,
		ts,
		sessionKey,
		ed25519.PrivateKey(edPrivRaw),
		plaintext,
	)
	if err != nil {
		return nil, err
	}
	envBytes, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}

	var resp *http.Response
	var respBody []byte
	var sendErr error
	for attempt := 0; attempt < maxTransportAttempts; attempt++ {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/agent/v1/ingest", bytes.NewReader(envBytes))
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "synapse-agent/"+config.AgentVersion)
		resp, sendErr = clientWithTimeout(c.HTTPClient, ingestTimeout).Do(req)
		if sendErr != nil {
			if attempt == maxTransportAttempts-1 || waitOrCancel(ctx, time.Duration(500<<uint(attempt))*time.Millisecond) != nil {
				break
			}
			continue
		}
		respBody, _ = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if retryableStatus(resp.StatusCode) && attempt < maxTransportAttempts-1 {
			if waitOrCancel(ctx, retryWait(attempt, resp.Header)) != nil {
				break
			}
			continue
		}
		break
	}
	if sendErr != nil {
		return nil, fmt.Errorf("erro ao enviar telemetria: %w", sendErr)
	}
	if resp == nil {
		return nil, fmt.Errorf("erro ao enviar telemetria: %w", ctx.Err())
	}

	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
		rej := parseIngestRejection(respBody)
		msg := rej.Error
		if strings.Contains(msg, "agent_revoked") ||
			strings.Contains(msg, "key_generation_mismatch") ||
			strings.Contains(msg, "agent_not_enrolled") {
			cfg.Revoked = true
			cfg.RevokedReason = msg
			return nil, fmt.Errorf("%w: %s", ErrRevoked, msg)
		}
		if msg == "replay_detected" && rej.HasServerLastSeq && rej.ServerLastSeq >= nextSeq {
			// O servidor já processou exatamente este envelope (resposta perdida
			// por timeout/rede e o mesmo envelope assinado foi reenviado).
			if rej.ServerLastSeq == nextSeq {
				cfg.LastSeq = nextSeq
				return nil, ErrAlreadyApplied
			}
			cfg.LastSeq = rej.ServerLastSeq
			return nil, fmt.Errorf("%w: local=%d servidor=%d", ErrSeqResync, nextSeq, rej.ServerLastSeq)
		}
		if msg == "timestamp_out_of_window" && rej.HasServerTime {
			return nil, &ClockSkewError{OffsetSeconds: ts - rej.ServerTime, ToleranceSeconds: rej.ToleranceSeconds}
		}
		return nil, fmt.Errorf("servidor rejeitou telemetria (HTTP %d): %s", resp.StatusCode, msg)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("erro no servidor de telemetria (HTTP %d): %s", resp.StatusCode, extractErrorMessage(respBody))
	}

	var rawReply struct {
		Status          string `json:"status"`
		Nonce           string `json:"nonce"`
		Ciphertext      string `json:"ciphertext"`
		ServerSignature string `json:"server_signature"`
	}
	if err := json.Unmarshal(respBody, &rawReply); err != nil {
		return nil, fmt.Errorf("resposta de ingestão inválida: %w", err)
	}
	if strings.TrimSpace(rawReply.ServerSignature) == "" {
		return nil, errors.New("resposta do servidor sem assinatura Ed25519 obrigatória")
	}
	if err := agentcrypto.VerifyReplySignature(
		cfg.ServerEd25519PubB64,
		cfg.AgentUUID,
		cfg.KeyGeneration,
		nextSeq,
		rawReply.Nonce,
		rawReply.Ciphertext,
		rawReply.ServerSignature,
	); err != nil {
		return nil, fmt.Errorf("falha na autenticidade da resposta do servidor: %w", err)
	}
	cfg.LastSeq = nextSeq

	plainReply, err := agentcrypto.OpenReply(
		cfg.AgentUUID,
		cfg.KeyGeneration,
		nextSeq,
		sessionKey,
		rawReply.Nonce,
		rawReply.Ciphertext,
	)
	if err != nil {
		return nil, err
	}
	var policy ServerPolicy
	if err := json.Unmarshal(plainReply, &policy); err != nil {
		return nil, fmt.Errorf("política do servidor inválida: %w", err)
	}
	return &policy, nil
}

func extractErrorMessage(body []byte) string {
	var m map[string]any
	if err := json.Unmarshal(body, &m); err == nil {
		if e, ok := m["error"].(string); ok && e != "" {
			// Referência curta gravada pelo servidor em logs/agent_ingest_errors.log.
			if ref, ok := m["ref"].(string); ok && ref != "" {
				return e + " (ref=" + ref + ")"
			}
			return e
		}
	}
	trimmed := strings.TrimSpace(string(body))
	if len(trimmed) > 240 {
		trimmed = trimmed[:240]
	}
	if trimmed == "" {
		return "resposta vazia"
	}
	return trimmed
}
