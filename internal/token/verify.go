package token

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

var (
	ErrInvalidPublicKeyLength = errors.New("invalid public key length")
	ErrInvalidTokenLength     = errors.New("invalid token length")
	ErrInvalidSignatureLength = errors.New("invalid signature length")
	ErrInvalidSignature       = errors.New("invalid signature")
	ErrExpiredToken           = errors.New("expired token")
	ErrUsedBeforeIssued       = errors.New("token is used before it is issued")
	ErrUsedBeforeValid        = errors.New("token is used before it is valid")
	ErrInvalidIssuer          = errors.New("invalid issuer")
	ErrInvalidAudience        = errors.New("invalid audience")
	ErrEmptyKid               = errors.New("empty kid claim")
)

func Verify(publicKey ed25519.PublicKey, tokenStr, expectedIssuer, expectedAudience string) (JWTPayload, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return JWTPayload{}, ErrInvalidPublicKeyLength
	}

	tokens := strings.Split(tokenStr, ".")
	if len(tokens) != 3 {
		return JWTPayload{}, ErrInvalidTokenLength
	}
	byteSlice, err := base64.RawURLEncoding.DecodeString(string(tokens[0]))
	if err != nil {
		return JWTPayload{}, err
	}

	var header JWTHeader

	err = json.Unmarshal(byteSlice, &header)
	if err != nil {
		return JWTPayload{}, err
	}

	if header.Alg != supported_algo {
		return JWTPayload{}, ErrUnsupportedAlgorithm
	}
	if header.Type != supported_type {
		return JWTPayload{}, ErrUnsupportedType
	}
	if header.Kid == "" {
		return JWTPayload{}, ErrEmptyKid
	}

	signatureByteSlice, err := base64.RawURLEncoding.DecodeString(string(tokens[2]))
	if err != nil {
		return JWTPayload{}, err
	}
	if len(signatureByteSlice) != ed25519.SignatureSize {
		return JWTPayload{}, ErrInvalidSignatureLength
	}

	signingInput := []byte(tokens[0] + "." + tokens[1])
	if !ed25519.Verify(publicKey, signingInput, signatureByteSlice) {
		return JWTPayload{}, ErrInvalidSignature
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(tokens[1])
	if err != nil {
		return JWTPayload{}, err
	}

	var payload JWTPayload

	err = json.Unmarshal(payloadBytes, &payload)
	if err != nil {
		return JWTPayload{}, err
	}

	if payload.Issuer != expectedIssuer {
		return JWTPayload{}, ErrInvalidIssuer
	}

	if payload.Audience != expectedAudience {
		return JWTPayload{}, ErrInvalidAudience
	}

	// i dont know how to add iss and aud checks
	now := time.Now()
	if !now.Before(time.Unix(payload.Expiration, 0)) {
		return JWTPayload{}, ErrExpiredToken
	}
	if now.Before(time.Unix(payload.NotBefore, 0)) {
		return JWTPayload{}, ErrUsedBeforeValid
	}
	if now.Before(time.Unix(payload.IssuedAt, 0)) {
		return JWTPayload{}, ErrUsedBeforeIssued
	}

	return payload, nil
}
