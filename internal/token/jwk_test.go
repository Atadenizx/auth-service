package token

import (
	"encoding/json"
	"errors"
	"testing"
)

func createTestKeyPair(t *testing.T) *KeyPair {
	t.Helper()

	keyPair, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("generating key pair: %v", err)
	}

	return keyPair
}

func TestConvertKeyPairsToJWKS(t *testing.T) {
	keyPair1 := createTestKeyPair(t)
	keyPair2 := createTestKeyPair(t)

	jwks, err := ConvertKeyPairsToJWKS([]*KeyPair{keyPair1, keyPair2})
	if err != nil {
		t.Fatalf("converting key pairs: %v", err)
	}

	if len(jwks.Keys) != 2 {
		t.Fatalf("expected 2 JWKs, got %d", len(jwks.Keys))
	}

	if jwks.Keys[0].KID != keyPair1.KeyID {
		t.Errorf("first JWK has incorrect KID")
	}

	if jwks.Keys[1].KID != keyPair2.KeyID {
		t.Errorf("second JWK has incorrect KID")
	}
}

func TestConvertKeyPairsToJWKSWithNilKeyPair(t *testing.T) {
	keyPair := createTestKeyPair(t)

	jwks, err := ConvertKeyPairsToJWKS([]*KeyPair{nil, keyPair, nil})
	if err != nil {
		t.Fatalf("converting key pairs: %v", err)
	}

	if len(jwks.Keys) != 1 {
		t.Fatalf("expected 1 JWK, got %d", len(jwks.Keys))
	}
}

func TestConvertKeyPairsToJWKSWithDuplicateKID(t *testing.T) {
	keyPair1 := createTestKeyPair(t)
	keyPair2 := createTestKeyPair(t)

	// Simulate two keys having the same identifier.
	keyPair2.KeyID = keyPair1.KeyID

	jwks, err := ConvertKeyPairsToJWKS([]*KeyPair{keyPair1, keyPair2})

	if !errors.Is(err, ErrDuplicateKeyID) {
		t.Fatalf("expected ErrDuplicateKeyID, got %v", err)
	}

	if len(jwks.Keys) != 0 {
		t.Fatalf("expected empty JWKS on error, got %d JWKs", len(jwks.Keys))
	}
}

func TestConvertKeyPairsToJWKSInvalidPublicKey(t *testing.T) {
	keyPair := createTestKeyPair(t)

	keyPair.PublicKey = keyPair.PublicKey[:10]

	_, err := ConvertKeyPairsToJWKS([]*KeyPair{keyPair})
	if err != ErrInvalidPublicKeyLength {
		t.Fatalf("expected ErrInvalidPublicKeyLength, got %v", err)
	}
}

func TestConvertKeyPairsToJWKSJSON(t *testing.T) {
	keyPair := createTestKeyPair(t)

	jwks, err := ConvertKeyPairsToJWKS([]*KeyPair{keyPair})
	if err != nil {
		t.Fatalf("converting key pairs: %v", err)
	}

	jsonBytes, err := json.Marshal(jwks)
	if err != nil {
		t.Fatalf("marshalling JWKS: %v", err)
	}

	var decoded JWKS
	if err := json.Unmarshal(jsonBytes, &decoded); err != nil {
		t.Fatalf("unmarshalling JWKS: %v", err)
	}

	if len(decoded.Keys) != 1 {
		t.Fatalf("expected 1 decoded JWK, got %d", len(decoded.Keys))
	}

	if decoded.Keys[0].KID != keyPair.KeyID {
		t.Errorf("decoded JWK has incorrect KID")
	}
}

func TestConvertKeyPairsToJWKSEmpty(t *testing.T) {
	jwks, err := ConvertKeyPairsToJWKS([]*KeyPair{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(jwks.Keys) != 0 {
		t.Fatalf("expected empty JWKS, got %d keys", len(jwks.Keys))
	}
}
