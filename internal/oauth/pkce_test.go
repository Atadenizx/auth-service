package oauth

import "testing"

func TestGenerateCodeVerifier(t *testing.T) {
	verifier, err := GenerateCodeVerifier()
	if err != nil {
		t.Fatalf("failed to generate verifier: %v", err)
	}
	if len(verifier) < 43 || len(verifier) > 128 {
		t.Fatalf("invalid verifier length: %d", len(verifier))
	}

	if !validCodeVerifier(verifier) {
		t.Fatal("generated verifier contains invalid characters")
	}
}

func TestGenerateCodeChallenge(t *testing.T) {
	// Test vector from RFC 7636.
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

	expected := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

	actual := GenerateCodeChallenge(verifier)

	if actual != expected {
		t.Fatalf("expected %s, got %s", expected, actual)
	}
}

func TestVerifyCodeChallenge(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := GenerateCodeChallenge(verifier)

	if !VerifyCodeChallenge(verifier, challenge) {
		t.Fatal("valid verifier was rejected")
	}

	if VerifyCodeChallenge(verifier, "incorrect-challenge") {
		t.Fatal("incorrect challenge was accepted")
	}
}

func TestVerifyCodeChallengeRejectsInvalidVerifier(t *testing.T) {
	if VerifyCodeChallenge("too-short", "anything") {
		t.Fatal("invalid verifier was accepted")
	}
}
