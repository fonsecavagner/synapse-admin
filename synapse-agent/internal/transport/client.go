package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"synapse-agent/internal/config"
	agentcrypto "synapse-agent/internal/crypto"
)

// ErrRevoked signals that the server revoked this agent's keys or bumped key_generation.
var ErrRevoked = errors.New("agente revogado ou chaves expiradas no servidor")

// ServerPolicy is decrypted from the server's reply to /api/agent/v1/ingest.
type ServerPolicy struct {
	Accepted      bool   `json:"accepted"`
	OverallStatus string `json:"overall_status"`
	ServerTime    string `json:"server_time"`
		Config        struct {
			IntervalSeconds    int                       `json:"interval_seconds"`
			MonitoredServices  []string                  `json:"monitored_services"`
			MonitoredProcesses []string                  `json:"monitored_processes"`
			SNMPEnabled        bool                      `json:"snmp_enabled"`
			SNMPTargets        []config.SNMPTarget       `json:"snmp_targets"`
			RemotePlugins      []config.RemotePluginSpec `json:"remote_plugins"`
		} `json:"config"`
	}

// Client handles HTTPS/HTTP push communication with agent_api.py.
type Client struct {
	BaseURL    string
	HTTPClient *http.Client
}

// NewClient constructs a transport client from Config.
func NewClient(cfg *config.Config) (*Client, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/")
	if base == "" {
		return nil, errors.New("server_url não configurado")
	}
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.InsecureSkipVerify,
	}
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
				TLSClientConfig:     tlsCfg,
				MaxIdleConns:        4,
				IdleConnTimeout:     90 * time.Second,
				TLSHandshakeTimeout: 10 * time.Second,
			},
		},
	}, nil
}

// Enroll performs first-connection asymmetric key negotiation and populates cfg in-memory.
func (c *Client) Enroll(ctx context.Context, cfg *config.Config, enrollmentToken string) (*agentcrypto.EnrollResponse, error) {
	id, err := agentcrypto.GenerateIdentity()
	if err != nil {
		return nil, err
	}
	reqPayload := map[string]any{
		"enrollment_token": strings.TrimSpace(enrollmentToken),
		"agent_x25519_pub": base64.StdEncoding.EncodeToString(id.X25519Pub),
		"agent_ed25519_pub": base64.StdEncoding.EncodeToString(id.Ed25519Pub),
		"interval_seconds": cfg.IntervalSeconds,
		"agent_version":    config.AgentVersion,
		"os":               runtime.GOOS,
		"arch":             runtime.GOARCH,
	}
	bodyBytes, err := json.Marshal(reqPayload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/agent/v1/enroll", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "synapse-agent/"+config.AgentVersion)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("erro de conexão no pareamento: %w", err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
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

// Ingest encrypts, signs, and pushes a telemetry payload to the server, returning the decrypted policy reply.
func (c *Client) Ingest(ctx context.Context, cfg *config.Config, payload any) (*ServerPolicy, error) {
	if !cfg.IsEnrolled() {
		return nil, errors.New("agente não está pareado ou está revogado")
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

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/agent/v1/ingest", bytes.NewReader(envBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "synapse-agent/"+config.AgentVersion)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("erro ao enviar telemetria: %w", err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
		msg := extractErrorMessage(respBody)
		if strings.Contains(msg, "agent_revoked") ||
			strings.Contains(msg, "key_generation_mismatch") ||
			strings.Contains(msg, "agent_not_enrolled") {
			cfg.Revoked = true
			cfg.RevokedReason = msg
			return nil, fmt.Errorf("%w: %s", ErrRevoked, msg)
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
		if strings.TrimSpace(cfg.ServerEd25519PubB64) != "" {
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
