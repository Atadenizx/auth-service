package token

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func createTestJWT(t *testing.T) (*KeyPair, JWTHeader, JWTPayload) {
	t.Helper()

	now := time.Now()

	keyPair, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("generating key pair: %v", err)
	}

	header := JWTHeader{
		Alg:  "EdDSA",
		Type: "JWT",
		Kid:  "test-key-1",
	}

	payload := JWTPayload{
		Issuer:     "https://auth.example.com",
		Subject:    "user-123",
		Audience:   "my-api",
		Expiration: now.Add(time.Hour).Unix(),
		IssuedAt:   now.Unix(),
		NotBefore:  now.Unix(),
		JWTID:      "test-token-123",
		Scope:      "read write",
	}

	return keyPair, header, payload
}

func TestSigningProcedure(t *testing.T) {
	keyPair, header, payload := createTestJWT(t)

	token, err := keyPair.Sign(header, payload)
	if err != nil {
		t.Fatalf("unable to sign key pair %v", err)
	}

	tokenSlice := strings.Split(token, ".")
	if len(tokenSlice) != 3 {
		t.Fatalf("expected token slice to be 3, got: %v", len(tokenSlice))
	}
}

func TestSignatureIsValid(t *testing.T) {
	keyPair, header, payload := createTestJWT(t)

	token, err := keyPair.Sign(header, payload)
	if err != nil {
		t.Fatalf("unable to sign key pair %v", err)
	}

	parts := strings.Split(token, ".")
	signingInput := []byte(parts[0] + "." + parts[1])

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal("unable to decode base64 signature")
	}

	validSignature := ed25519.Verify(keyPair.PublicKey, signingInput, signature)
	if !validSignature {
		t.Fatal("signature is not valid")
	}
}

func TestTamperedPayload(t *testing.T) {
	keyPair, header, payload := createTestJWT(t)

	now := time.Now()

	payload2 := JWTPayload{
		Issuer:     "BE",
		Subject:    "SubjectBE",
		Audience:   "AudcienceBE",
		Expiration: now.Add(jwtTTL).Unix(),
		IssuedAt:   now.Unix(),
		NotBefore:  now.Unix(),
		JWTID:      "JWTID1232",
		Scope:      "ScopeBE",
	}
	byteSlice, err := json.Marshal(payload2)
	if err != nil {
		t.Fatal("unable to marshal")
	}
	tamperedPayload := base64.RawURLEncoding.EncodeToString(byteSlice)

	token, err := keyPair.Sign(header, payload)
	if err != nil {
		t.Fatalf("unable to sign key pair %v", err)
	}

	parts := strings.Split(token, ".")
	signingInput := []byte(parts[0] + "." + tamperedPayload)

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal("unable to decode base64 signature")
	}

	validSignature := ed25519.Verify(keyPair.PublicKey, signingInput, signature)
	if validSignature {
		t.Fatal("expected signature to be not valid, but got valid")
	}
}
