package oauth

import (
	"errors"
	"testing"
)

func TestAuthorizationCodeIssueAndConsume(t *testing.T) {
	store := NewMemoryAuthorizationCodeStore()

	original := AuthorizationCode{
		ClientID:      "web-client",
		UserID:        "user-123",
		RedirectURI:   "http://localhost:3000/callback",
		CodeChallenge: "example-challenge",
		Scopes:        []string{"openid", "profile"},
	}

	code, err := store.Issue(original)
	if err != nil {
		t.Fatalf("failed to issue code: %v", err)
	}

	if code == "" {
		t.Fatal("issued code is empty")
	}

	consumed, err := store.Consume(code)
	if err != nil {
		t.Fatalf("failed to consume code: %v", err)
	}

	if consumed.ClientID != original.ClientID {
		t.Errorf("expected client ID %q, got %q",
			original.ClientID, consumed.ClientID)
	}

	if consumed.UserID != original.UserID {
		t.Errorf("expected user ID %q, got %q",
			original.UserID, consumed.UserID)
	}

	if consumed.RedirectURI != original.RedirectURI {
		t.Errorf("unexpected redirect URI: %q", consumed.RedirectURI)
	}
}

func TestAuthorizationCodeCanOnlyBeConsumedOnce(t *testing.T) {
	store := NewMemoryAuthorizationCodeStore()

	code, err := store.Issue(AuthorizationCode{
		ClientID:      "web-client",
		UserID:        "user-123",
		RedirectURI:   "http://localhost:3000/callback",
		CodeChallenge: "example-challenge",
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = store.Consume(code)
	if err != nil {
		t.Fatalf("first consume failed: %v", err)
	}

	_, err = store.Consume(code)

	if !errors.Is(err, ErrInvalidAuthorizationCode) {
		t.Fatalf("expected invalid code error, got %v", err)
	}
}

func TestAuthorizationCodeRejectsUnknownCode(t *testing.T) {
	store := NewMemoryAuthorizationCodeStore()

	_, err := store.Consume("not-a-real-code")

	if !errors.Is(err, ErrInvalidAuthorizationCode) {
		t.Fatalf("expected invalid code error, got %v", err)
	}
}
