package token

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
)

// JWKS = json web key set

/*
a JSON object containing an array of public cryptographic keys
(JWKs) used to verify signatures—most commonly on JSON Web Tokens
(JWTs)—issued by an authorization server
*/

const jwk_kty = "OKP"
const jwt_crv = "Ed25519"
const jwt_use = "sig"
const jwt_algo = supported_algo

var (
	ErrNilKeyPair     = errors.New("nil key pair pointer")
	ErrDuplicateKeyID = errors.New("duplicate key ID")
)

type JWK struct {
	Kty string `json:"kty"` // key type
	Crv string `json:"crv"` // curve: Ed25519
	X   string `json:"x"`   // base64 encoded public key
	KID string `json:"kid"` // key identifier
	Use string `json:"use"` // intended use sig
	Alg string `json:"alg"` // algorith EdDSA
}

type JWKS struct {
	Keys []JWK `json:"keys"`
}

func ConvertKeyPairToJWK(keypair *KeyPair) (JWK, error) {
	if keypair == nil {
		return JWK{}, ErrNilKeyPair
	}
	if len(keypair.PublicKey) != ed25519.PublicKeySize {
		return JWK{}, ErrInvalidPublicKeyLength
	}
	if keypair.KeyID == "" {
		return JWK{}, ErrNoKid
	}

	encededPubKey := base64.RawURLEncoding.EncodeToString([]byte(keypair.PublicKey))

	jwk := JWK{
		Kty: jwk_kty,
		Crv: jwt_crv,
		Use: jwt_use,
		Alg: jwt_algo,
		X:   encededPubKey,
		KID: keypair.KeyID,
	}

	return jwk, nil
}

func ConvertKeyPairsToJWKS(keyPairs []*KeyPair) (JWKS, error) {
	keys := make([]JWK, 0, len(keyPairs))
	seen := make(map[string]struct{}, len(keyPairs))

	for _, keyPair := range keyPairs {
		if keyPair == nil {
			continue
		}

		jwk, err := ConvertKeyPairToJWK(keyPair)
		if err != nil {
			return JWKS{}, err
		}

		if _, exists := seen[jwk.KID]; exists {
			return JWKS{}, ErrDuplicateKeyID
		}

		seen[jwk.KID] = struct{}{}
		keys = append(keys, jwk)
	}

	return JWKS{Keys: keys}, nil
}
