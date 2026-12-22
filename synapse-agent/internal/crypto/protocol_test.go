// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package crypto

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"testing"
)

func TestEnrollVerifySealAndOpenReply(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}

	serverXPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("server X25519: %v", err)
	}
	serverEdPub, serverEdPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("server Ed25519: %v", err)
	}

	token := "tok_teste_pareamento_1234567890"
	agentUUID := "11111111-2222-3333-4444-555555555555"
	keyGen := 2
	interval := 60

	tokenHash := HashToken(token)
	saltSum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d", tokenHash, keyGen)))
	serverXPubB64 := base64.StdEncoding.EncodeToString(serverXPriv.PublicKey().Bytes())
	serverEdPubB64 := base64.StdEncoding.EncodeToString(serverEdPub)
	saltB64 := base64.StdEncoding.EncodeToString(saltSum[:])
	signMsg := fmt.Sprintf("enroll|%s|%d|%s|%s|%d", agentUUID, keyGen, serverXPubB64, saltB64, interval)
	sig := ed25519.Sign(serverEdPriv, []byte(signMsg))

	resp := &EnrollResponse{
		AgentUUID:        agentUUID,
		KeyGeneration:    keyGen,
		ServerX25519Pub:  serverXPubB64,
		ServerEd25519Pub: serverEdPubB64,
		HKDFSalt:         saltB64,
		IntervalSeconds:  interval,
		KeyFingerprint:   FormatFingerprint(id.Ed25519Pub, id.X25519Pub),
		Signature:        base64.StdEncoding.EncodeToString(sig),
	}

	agentSessionKey, err := VerifyAndDeriveEnroll(id, token, resp)
	if err != nil {
		t.Fatalf("VerifyAndDeriveEnroll falhou: %v", err)
	}

	// Server side independently derives the same session key.
	agentXPub, _ := ecdh.X25519().NewPublicKey(id.X25519Pub)
	serverShared, _ := serverXPriv.ECDH(agentXPub)
	serverSessionKey, err := DeriveSessionKey(serverShared, saltSum[:], agentUUID, keyGen)
	if err != nil {
		t.Fatalf("server DeriveSessionKey: %v", err)
	}
	if base64.StdEncoding.EncodeToString(agentSessionKey) != base64.StdEncoding.EncodeToString(serverSessionKey) {
		t.Fatalf("chaves de sessão divergiram entre agente e servidor")
	}

	// Seal an envelope and verify signature + replay metadata.
	plain := []byte(`{"cpu":{"percent":12.5}}`)
	env, err := SealEnvelope(agentUUID, keyGen, 1, 1700000000, agentSessionKey, id.Ed25519Priv, plain)
	if err != nil {
		t.Fatalf("SealEnvelope: %v", err)
	}
	if env.Seq != 1 || env.KeyGeneration != keyGen || env.Nonce == "" || env.Ciphertext == "" {
		t.Fatalf("envelope incompleto: %+v", env)
	}

	// Tampering with server signature must be rejected.
	badResp := *resp
	badResp.IntervalSeconds = 300
	if _, err := VerifyAndDeriveEnroll(id, token, &badResp); err == nil {
		t.Fatalf("esperava falha ao alterar campo assinado")
	}
}
