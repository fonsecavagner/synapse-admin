// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const ProtocolInfoPrefix = "synapse-agent-v1"

// AgentIdentity holds the per-agent asymmetric keypairs generated on first enrollment.
type AgentIdentity struct {
	X25519Priv  *ecdh.PrivateKey
	X25519Pub   []byte // 32 bytes
	Ed25519Priv ed25519.PrivateKey
	Ed25519Pub  ed25519.PublicKey // 32 bytes
}

// EnrollResponse mirrors the JSON payload returned by POST /api/agent/v1/enroll.
type EnrollResponse struct {
	AgentUUID        string `json:"agent_uuid"`
	KeyGeneration    int    `json:"key_generation"`
	ServerX25519Pub  string `json:"server_x25519_pub"`
	ServerEd25519Pub string `json:"server_ed25519_pub"`
	HKDFSalt         string `json:"hkdf_salt"`
	IntervalSeconds  int    `json:"interval_seconds"`
	KeyFingerprint   string `json:"key_fingerprint"`
	Signature        string `json:"signature"`
	MachineID        int    `json:"machine_id"`
	ClientID         int    `json:"client_id"`
}

// Envelope is the signed and AES-256-GCM encrypted payload sent to POST /api/agent/v1/ingest.
type Envelope struct {
	AgentUUID     string `json:"agent_uuid"`
	KeyGeneration int    `json:"key_generation"`
	Seq           int64  `json:"seq"`
	Timestamp     int64  `json:"timestamp"`
	Nonce         string `json:"nonce"`
	Ciphertext    string `json:"ciphertext"`
	Signature     string `json:"signature"`
}

// GenerateIdentity generates fresh X25519 and Ed25519 keypairs for an agent.
func GenerateIdentity() (*AgentIdentity, error) {
	xPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("falha ao gerar chave X25519: %w", err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("falha ao gerar chave Ed25519: %w", err)
	}
	return &AgentIdentity{
		X25519Priv:  xPriv,
		X25519Pub:   xPriv.PublicKey().Bytes(),
		Ed25519Priv: edPriv,
		Ed25519Pub:  edPub,
	}, nil
}

// FormatFingerprint reproduces telemetry.format_fingerprint bit-for-bit.
func FormatFingerprint(edPubRaw, xPubRaw []byte) string {
	h := sha256.New()
	h.Write(edPubRaw)
	h.Write(xPubRaw)
	sum := strings.ToUpper(hex.EncodeToString(h.Sum(nil))[:24])
	parts := make([]string, 0, 6)
	for i := 0; i < len(sum); i += 4 {
		parts = append(parts, sum[i:i+4])
	}
	return strings.Join(parts, "-")
}

// HashToken returns hex(SHA256(strings.TrimSpace(token))).
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return hex.EncodeToString(sum[:])
}

// DeriveSessionKey derives the 32-byte AES-256-GCM session key via HKDF-SHA256.
func DeriveSessionKey(sharedSecret, salt []byte, agentUUID string, keyGeneration int) ([]byte, error) {
	info := fmt.Sprintf("%s|%s|%d", ProtocolInfoPrefix, agentUUID, keyGeneration)
	return hkdf.Key(sha256.New, sharedSecret, salt, info, 32)
}

// VerifyAndDeriveEnroll validates the server's Ed25519 signature, salt binding, fingerprint,
// and derives the per-agent AES-256-GCM session key.
func VerifyAndDeriveEnroll(id *AgentIdentity, enrollmentToken string, resp *EnrollResponse) ([]byte, error) {
	if id == nil || resp == nil {
		return nil, errors.New("identidade ou resposta de pareamento ausente")
	}
	serverXPubRaw, err := decodeExact(resp.ServerX25519Pub, 32)
	if err != nil {
		return nil, fmt.Errorf("server_x25519_pub inválido: %w", err)
	}
	serverEdPubRaw, err := decodeExact(resp.ServerEd25519Pub, 32)
	if err != nil {
		return nil, fmt.Errorf("server_ed25519_pub inválido: %w", err)
	}
	salt, err := decodeExact(resp.HKDFSalt, 32)
	if err != nil {
		return nil, fmt.Errorf("hkdf_salt inválido: %w", err)
	}
	sig, err := decodeExact(resp.Signature, ed25519.SignatureSize)
	if err != nil {
		return nil, fmt.Errorf("assinatura do servidor inválida: %w", err)
	}

	// Verify HKDF salt matches token hash + key_generation.
	tokenHash := HashToken(enrollmentToken)
	expectedSalt := sha256.Sum256([]byte(fmt.Sprintf("%s|%d", tokenHash, resp.KeyGeneration)))
	if subtle.ConstantTimeCompare(salt, expectedSalt[:]) != 1 {
		return nil, errors.New("salt HKDF divergente do token de pareamento")
	}

	// Verify Ed25519 signature from server.
	signMsg := fmt.Sprintf("enroll|%s|%d|%s|%s|%d",
		resp.AgentUUID,
		resp.KeyGeneration,
		resp.ServerX25519Pub,
		resp.HKDFSalt,
		resp.IntervalSeconds,
	)
	if !ed25519.Verify(ed25519.PublicKey(serverEdPubRaw), []byte(signMsg), sig) {
		return nil, errors.New("assinatura Ed25519 do servidor falhou na verificação")
	}

	// Verify local fingerprint matches server calculation.
	expectedFP := FormatFingerprint(id.Ed25519Pub, id.X25519Pub)
	if resp.KeyFingerprint != expectedFP {
		return nil, fmt.Errorf("fingerprint divergente: servidor=%s local=%s", resp.KeyFingerprint, expectedFP)
	}

	serverXPub, err := ecdh.X25519().NewPublicKey(serverXPubRaw)
	if err != nil {
		return nil, fmt.Errorf("chave pública X25519 do servidor rejeitada: %w", err)
	}
	shared, err := id.X25519Priv.ECDH(serverXPub)
	if err != nil {
		return nil, fmt.Errorf("falha no acordo ECDH X25519: %w", err)
	}
	return DeriveSessionKey(shared, salt, resp.AgentUUID, resp.KeyGeneration)
}

// SealEnvelope encrypts plaintext with AES-256-GCM and signs the envelope with Ed25519.
func SealEnvelope(
	agentUUID string,
	keyGeneration int,
	seq int64,
	timestamp int64,
	sessionKey []byte,
	edPriv ed25519.PrivateKey,
	plaintext []byte,
) (*Envelope, error) {
	if len(sessionKey) != 32 {
		return nil, errors.New("chave de sessão AES-256 inválida")
	}
	if len(edPriv) != ed25519.PrivateKeySize {
		return nil, errors.New("chave privada Ed25519 inválida")
	}
	block, err := aes.NewCipher(sessionKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("falha ao gerar nonce aleatório: %w", err)
	}
	aad := []byte(fmt.Sprintf("%s|%d|%d|%d", agentUUID, keyGeneration, seq, timestamp))
	ciphertext := gcm.Seal(nil, nonce, plaintext, aad)
	nonceB64 := base64.StdEncoding.EncodeToString(nonce)
	ctB64 := base64.StdEncoding.EncodeToString(ciphertext)
	signMsg := []byte(fmt.Sprintf("%s|%d|%d|%d|%s|%s", agentUUID, keyGeneration, seq, timestamp, nonceB64, ctB64))
	sig := ed25519.Sign(edPriv, signMsg)
	return &Envelope{
		AgentUUID:     agentUUID,
		KeyGeneration: keyGeneration,
		Seq:           seq,
		Timestamp:     timestamp,
		Nonce:         nonceB64,
		Ciphertext:    ctB64,
		Signature:     base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// OpenReply decrypts the AES-256-GCM encrypted server reply returned by /api/agent/v1/ingest.
func OpenReply(
	agentUUID string,
	keyGeneration int,
	seq int64,
	sessionKey []byte,
	nonceB64 string,
	ciphertextB64 string,
) ([]byte, error) {
	if len(sessionKey) != 32 {
		return nil, errors.New("chave de sessão inválida")
	}
	nonce, err := decodeExact(nonceB64, 12)
	if err != nil {
		return nil, fmt.Errorf("nonce de resposta inválido: %w", err)
	}
	ct, err := base64.StdEncoding.DecodeString(strings.TrimSpace(ciphertextB64))
	if err != nil {
		return nil, fmt.Errorf("ciphertext de resposta inválido: %w", err)
	}
	block, err := aes.NewCipher(sessionKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aad := []byte(fmt.Sprintf("reply|%s|%d|%d", agentUUID, keyGeneration, seq))
	plain, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, fmt.Errorf("falha ao decifrar resposta do servidor: %w", err)
	}
	return plain, nil
}

// VerifyReplySignature authenticates the server's Ed25519 signature over the encrypted ingest reply.
func VerifyReplySignature(
	serverEd25519PubB64 string,
	agentUUID string,
	keyGeneration int,
	seq int64,
	nonceB64 string,
	ciphertextB64 string,
	signatureB64 string,
) error {
	pubRaw, err := decodeExact(serverEd25519PubB64, ed25519.PublicKeySize)
	if err != nil {
		return fmt.Errorf("chave pública Ed25519 do servidor inválida: %w", err)
	}
	sigRaw, err := decodeExact(signatureB64, ed25519.SignatureSize)
	if err != nil {
		return fmt.Errorf("assinatura Ed25519 da resposta do servidor inválida: %w", err)
	}
	msg := fmt.Sprintf("reply|%s|%d|%d|%s|%s", agentUUID, keyGeneration, seq, strings.TrimSpace(nonceB64), strings.TrimSpace(ciphertextB64))
	if !ed25519.Verify(ed25519.PublicKey(pubRaw), []byte(msg), sigRaw) {
		return errors.New("assinatura Ed25519 da resposta do servidor falhou")
	}
	return nil
}

// SealLocalData encrypts sensitive agent-local config (such as SNMP credentials) at rest using AES-256-GCM
// with a storage key derived via HKDF-SHA256 from the agent's session key.
func SealLocalData(sessionKey []byte, agentUUID, purpose string, plaintext []byte) (string, error) {
	if len(sessionKey) != 32 {
		return "", errors.New("chave de sessão inválida para cifragem local")
	}
	storageKey, err := hkdf.Key(sha256.New, sessionKey, []byte("synapse-agent-local-v1"), fmt.Sprintf("%s|%s", agentUUID, purpose), 32)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(storageKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, plaintext, []byte(purpose+"|"+agentUUID))
	return base64.StdEncoding.EncodeToString(ct), nil
}

// OpenLocalData decrypts data previously protected with SealLocalData.
func OpenLocalData(sessionKey []byte, agentUUID, purpose, sealedB64 string) ([]byte, error) {
	if len(sessionKey) != 32 {
		return nil, errors.New("chave de sessão inválida para decifragem local")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sealedB64))
	if err != nil || len(raw) < 12+16 {
		return nil, errors.New("blob cifrado local inválido")
	}
	storageKey, err := hkdf.Key(sha256.New, sessionKey, []byte("synapse-agent-local-v1"), fmt.Sprintf("%s|%s", agentUUID, purpose), 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(storageKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, raw[:12], raw[12:], []byte(purpose+"|"+agentUUID))
}

func decodeExact(b64 string, expected int) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, err
	}
	if len(raw) != expected {
		return nil, fmt.Errorf("tamanho esperado %d bytes, recebido %d", expected, len(raw))
	}
	return raw, nil
}
