package token

import (
	"strings"
	"testing"
	"time"
)

func createTestTokenIssuer(t *testing.T) *TokenIssuer {
	t.Helper()

	keyPair, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("generating key pair: %v", err)
	}

	return &TokenIssuer{
		keyPair:  keyPair,
		issuer:   "https://auth.example.com",
		audience: "payments-api",
		ttl:      15 * time.Minute,
	}
}

func TestIssueValidToken(t *testing.T) {
	issuer := createTestTokenIssuer(t)

	scopes := []string{"read", "write"}

	tokenString, err := issuer.Issue("user-123", scopes)
	if err != nil {
		t.Fatalf("issuing token: %v", err)
	}

	if tokenString == "" {
		t.Fatal("expected non-empty token")
	}

	payload, err := Verify(
		issuer.keyPair.PublicKey,
		tokenString,
		issuer.issuer,
		issuer.audience,
	)
	if err != nil {
		t.Fatalf("verifying issued token: %v", err)
	}

	if payload.Subject != "user-123" {
		t.Errorf("expected subject user-123, got %q", payload.Subject)
	}

	if payload.Issuer != issuer.issuer {
		t.Errorf("expected issuer %q, got %q", issuer.issuer, payload.Issuer)
	}

	if payload.Audience != issuer.audience {
		t.Errorf("expected audience %q, got %q", issuer.audience, payload.Audience)
	}

	if payload.Scope != "read write" {
		t.Errorf("expected scope %q, got %q", "read write", payload.Scope)
	}

	if payload.JWTID == "" {
		t.Error("expected non-empty JWT ID")
	}
}

func TestIssueUniqueJWTIDs(t *testing.T) {
	issuer := createTestTokenIssuer(t)

	token1, err := issuer.Issue("user-123", []string{"read"})
	if err != nil {
		t.Fatalf("issuing first token: %v", err)
	}

	token2, err := issuer.Issue("user-123", []string{"read"})
	if err != nil {
		t.Fatalf("issuing second token: %v", err)
	}

	payload1, err := Verify(issuer.keyPair.PublicKey, token1, issuer.issuer, issuer.audience)
	if err != nil {
		t.Fatal(err)
	}

	payload2, err := Verify(issuer.keyPair.PublicKey, token2, issuer.issuer, issuer.audience)
	if err != nil {
		t.Fatal(err)
	}

	if payload1.JWTID == payload2.JWTID {
		t.Fatal("expected unique JWT IDs")
	}
}

func TestIssueEmptySubject(t *testing.T) {
	issuer := createTestTokenIssuer(t)

	_, err := issuer.Issue("", []string{"read"})
	if err != ErrEmptySubject {
		t.Fatalf("expected ErrEmptySubject, got %v", err)
	}
}

func TestIssueEmptyScopes(t *testing.T) {
	issuer := createTestTokenIssuer(t)

	_, err := issuer.Issue("user-123", []string{})
	if err != ErrEmptyScopesSlice {
		t.Fatalf("expected ErrEmptyScopesSlice, got %v", err)
	}
}

func TestIssueNilIssuer(t *testing.T) {
	var issuer *TokenIssuer

	_, err := issuer.Issue("user-123", []string{"read"})
	if err != ErrNilTokenIssuer {
		t.Fatalf("expected ErrNilTokenIssuer, got %v", err)
	}
}

func TestIssueNilKeyPair(t *testing.T) {
	issuer := createTestTokenIssuer(t)
	issuer.keyPair = nil

	_, err := issuer.Issue("user-123", []string{"read"})
	if err != ErrNilKeyPair {
		t.Fatalf("expected ErrNilKeyPair, got %v", err)
	}
}

func TestIssueExpiration(t *testing.T) {
	issuer := createTestTokenIssuer(t)

	before := time.Now()

	tokenString, err := issuer.Issue("user-123", []string{"read"})
	if err != nil {
		t.Fatalf("issuing token: %v", err)
	}

	payload, err := Verify(issuer.keyPair.PublicKey, tokenString, issuer.issuer, issuer.audience)
	if err != nil {
		t.Fatalf("verifying token: %v", err)
	}

	expectedExpiry := before.Add(issuer.ttl).Unix()

	if payload.Expiration < expectedExpiry ||
		payload.Expiration > time.Now().Add(issuer.ttl).Unix() {
		t.Errorf("unexpected expiration timestamp: %d", payload.Expiration)
	}
}

func TestIssueTokenStructure(t *testing.T) {
	issuer := createTestTokenIssuer(t)

	tokenString, err := issuer.Issue("user-123", []string{"read"})
	if err != nil {
		t.Fatal(err)
	}

	parts := strings.Split(tokenString, ".")

	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT segments, got %d", len(parts))
	}

	for i, part := range parts {
		if part == "" {
			t.Errorf("JWT segment %d is empty", i)
		}
	}
}
