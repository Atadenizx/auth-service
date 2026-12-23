package token

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
)

/*
- ed25519.PublicKey is a byte slice.
- ed25519.PrivateKey is also a byte slice.
- Public key size: 32 bytes.
- Private key size: 64 bytes.
- The private key signs JWTs.
- The public key verifies JWTs.
*/

type KeyPair struct {
	KeyID      string
	PublicKey  ed25519.PublicKey
	PrivateKey ed25519.PrivateKey
}

func GenerateKeyPair() (*KeyPair, error) {
	pubK, privK, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, err
	}

	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, err
	}

	keyID := base64.RawURLEncoding.EncodeToString(idBytes[:])

	keyPair := &KeyPair{
		KeyID:      keyID,
		PublicKey:  pubK,
		PrivateKey: privK,
	}

	return keyPair, nil
}
