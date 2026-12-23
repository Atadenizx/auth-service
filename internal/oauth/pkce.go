package oauth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
)

const verifierByteLength = 32

// GenerateCodeVerifier generates a cryptographically random PKCE verifier.
// This function is primarily useful for our test client.
func GenerateCodeVerifier() (string, error) {
	var randomBytes [verifierByteLength]byte

	if _, err := rand.Read(randomBytes[:]); err != nil {
		return "", fmt.Errorf("generating code verifier: %w", err)
	}

	return base64.RawURLEncoding.EncodeToString(randomBytes[:]), nil
}

// GenerateCodeChallenge calculates the S256 challenge for a verifier.
func GenerateCodeChallenge(verifier string) string {
	hash := sha256.Sum256([]byte(verifier))

	return base64.RawURLEncoding.EncodeToString(hash[:])
}

// VerifyCodeChallenge checks whether a verifier matches its challenge.
func VerifyCodeChallenge(verifier, challenge string) bool {
	if !validCodeVerifier(verifier) {
		return false
	}

	expected := GenerateCodeChallenge(verifier)

	return subtle.ConstantTimeCompare(
		[]byte(expected),
		[]byte(challenge),
	) == 1
}

func validCodeVerifier(verifier string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}

	for i := 0; i < len(verifier); i++ {
		c := verifier[i]

		valid := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~'

		if !valid {
			return false
		}
	}

	return true
}
