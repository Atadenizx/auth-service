package token

import (
	"crypto/ed25519"
	"testing"
)

func TestGenerateKeyPair(t *testing.T) {
	keyPair, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("failed to generate key pair: %v", err)
	}

	if len(keyPair.PublicKey) != ed25519.PublicKeySize {
		t.Fatal("public key length does not match 32")
	}

	if len(keyPair.PrivateKey) != ed25519.PrivateKeySize {
		t.Fatal("private keey length does not match 64")
	}
}
