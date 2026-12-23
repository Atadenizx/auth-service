package token

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const supported_algo = "EdDSA"
const supported_type = "JWT"

var (
	ErrNoKid                = errors.New("invalid keyID")
	ErrUnsupportedAlgorithm = errors.New("unsupported signing algorithm")
	ErrUnsupportedType      = errors.New("unsupported type")
)

func (k *KeyPair) Sign(payload JWTPayload) (string, error) {
	if k == nil {
		return "", ErrNilKeyPair
	}

	if len(k.PrivateKey) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("invalid private key size")
	}

	if k.KeyID == "" {
		return "", ErrNoKid
	}

	header := JWTHeader{
		Alg:  supported_algo,
		Type: supported_type,
		Kid:  k.KeyID,
	}

	byteSlice, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("marshalling JWT header: %w", err)
	}
	headerStr := base64.RawURLEncoding.EncodeToString(byteSlice)

	byteSlice, err = json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshalling JWT payload: %w", err)
	}
	payloadStr := base64.RawURLEncoding.EncodeToString(byteSlice)

	concatStr := headerStr + "." + payloadStr

	signed := ed25519.Sign(k.PrivateKey, []byte(concatStr))
	signedStr := base64.RawURLEncoding.EncodeToString(signed)

	strArr := []string{headerStr, payloadStr, signedStr}

	return strings.Join(strArr, "."), nil
}
