package token

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func createSignedTestToken(t *testing.T, header JWTHeader, payload JWTPayload, keyPair *KeyPair) string {
	t.Helper()

	token, err := keyPair.Sign(header, payload)
	if err != nil {
		t.Fatalf("signing test token: %v", err)
	}

	return token
}

func TestVerifyValidToken(t *testing.T) {
	keyPair, header, payload := createTestJWT(t)

	token := createSignedTestToken(t, header, payload, keyPair)

	got, err := Verify(
		keyPair.PublicKey,
		token,
		payload.Issuer,
		payload.Audience,
	)
	if err != nil {
		t.Fatalf("expected valid token, got error: %v", err)
	}

	if got != payload {
		t.Fatalf("payload mismatch:\ngot:  %+v\nwant: %+v", got, payload)
	}
}

func TestVerifyWrongPublicKey(t *testing.T) {
	keyPair, header, payload := createTestJWT(t)
	otherKeyPair, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("generating second key pair: %v", err)
	}

	token := createSignedTestToken(t, header, payload, keyPair)

	_, err = Verify(otherKeyPair.PublicKey, token, payload.Issuer, payload.Audience)
	if err != ErrInvalidSignature {
		t.Fatalf("expected ErrInvalidSignature, got: %v", err)
	}
}

func TestVerifyInvalidPublicKeyLength(t *testing.T) {
	_, header, payload := createTestJWT(t)

	token := strings.Join([]string{"a", "b", "c"}, ".")

	_, err := Verify(ed25519.PublicKey{1, 2, 3}, token, payload.Issuer, payload.Audience)
	if err != ErrInvalidPublicKeyLength {
		t.Fatalf("expected ErrInvalidPublicKeyLength, got: %v", err)
	}

	_ = header
}

func TestVerifyInvalidTokenLength(t *testing.T) {
	_, _, payload := createTestJWT(t)

	_, err := Verify(
		ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)),
		"only.two",
		payload.Issuer,
		payload.Audience,
	)

	if err != ErrInvalidTokenLength {
		t.Fatalf("expected ErrInvalidTokenLength, got: %v", err)
	}
}

func TestVerifyInvalidSignature(t *testing.T) {
	keyPair, header, payload := createTestJWT(t)
	token := createSignedTestToken(t, header, payload, keyPair)

	parts := strings.Split(token, ".")
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}

	signature[0] ^= 0xFF
	parts[2] = base64.RawURLEncoding.EncodeToString(signature)

	_, err = Verify(keyPair.PublicKey, strings.Join(parts, "."), payload.Issuer, payload.Audience)
	if err != ErrInvalidSignature {
		t.Fatalf("expected ErrInvalidSignature, got: %v", err)
	}
}

func TestVerifyInvalidClaims(t *testing.T) {
	tests := []struct {
		name        string
		mutate      func(*JWTPayload)
		issuer      string
		audience    string
		expectedErr error
	}{
		{
			name:        "wrong issuer",
			issuer:      "https://wrong.example.com",
			expectedErr: ErrInvalidIssuer,
		},
		{
			name:        "wrong audience",
			audience:    "another-api",
			expectedErr: ErrInvalidAudience,
		},
		{
			name: "expired token",
			mutate: func(p *JWTPayload) {
				p.Expiration = time.Now().Add(-time.Hour).Unix()
			},
			expectedErr: ErrExpiredToken,
		},
		{
			name: "not yet valid",
			mutate: func(p *JWTPayload) {
				p.NotBefore = time.Now().Add(time.Hour).Unix()
			},
			expectedErr: ErrUsedBeforeValid,
		},
		{
			name: "issued in the future",
			mutate: func(p *JWTPayload) {
				p.IssuedAt = time.Now().Add(time.Hour).Unix()
			},
			expectedErr: ErrUsedBeforeIssued,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keyPair, header, payload := createTestJWT(t)

			if tt.mutate != nil {
				tt.mutate(&payload)
			}

			token := createSignedTestToken(t, header, payload, keyPair)

			issuer := payload.Issuer
			if tt.issuer != "" {
				issuer = tt.issuer
			}

			audience := payload.Audience
			if tt.audience != "" {
				audience = tt.audience
			}

			_, err := Verify(keyPair.PublicKey, token, issuer, audience)
			if err != tt.expectedErr {
				t.Fatalf("expected %v, got %v", tt.expectedErr, err)
			}
		})
	}
}

func TestVerifyTamperedPayload(t *testing.T) {
	keyPair, header, payload := createTestJWT(t)
	token := createSignedTestToken(t, header, payload, keyPair)

	parts := strings.Split(token, ".")

	payload.JWTID = "tampered-id"
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}

	parts[1] = base64.RawURLEncoding.EncodeToString(payloadBytes)

	_, err = Verify(keyPair.PublicKey, strings.Join(parts, "."), payload.Issuer, payload.Audience)
	if err != ErrInvalidSignature {
		t.Fatalf("expected ErrInvalidSignature, got: %v", err)
	}
}
