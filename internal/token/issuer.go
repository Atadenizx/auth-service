package token

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"time"
)

type TokenIssuer struct {
	keyPair  *KeyPair
	issuer   string
	audience string
	ttl      time.Duration
}

var (
	ErrInvalidPrivateKeyLength   = errors.New("invalid private key length")
	ErrNilTokenIssuer            = errors.New("nil token issuer")
	ErrEmptyIssuer               = errors.New("empty issuer")
	ErrEmptyAudience             = errors.New("empty audience")
	ErrEmptySubject              = errors.New("empty subject")
	ErrNonPositiveTTL            = errors.New("TTL must be positive")
	ErrEmptyScopesSlice          = errors.New("empty scopes slice")
	ErrNoEmptyScopeInScopesSlice = errors.New("empty scope in scopes slice")
)

func NewTokenIssuer(
	keyPair *KeyPair,
	issuer string,
	audience string,
	ttl time.Duration,
) (*TokenIssuer, error) {
	if keyPair == nil {
		return nil, ErrNilKeyPair
	}

	if len(keyPair.PrivateKey) != ed25519.PrivateKeySize {
		return nil, ErrInvalidPrivateKeyLength
	}

	if len(keyPair.PublicKey) != ed25519.PublicKeySize {
		return nil, ErrInvalidPublicKeyLength
	}

	if keyPair.KeyID == "" {
		return nil, ErrNoKid
	}

	if issuer == "" {
		return nil, ErrEmptyIssuer
	}

	if audience == "" {
		return nil, ErrEmptyAudience
	}

	if ttl <= 0 {
		return nil, ErrNonPositiveTTL
	}

	return &TokenIssuer{
		keyPair:  keyPair,
		issuer:   issuer,
		audience: audience,
		ttl:      ttl,
	}, nil
}

func (i *TokenIssuer) Issue(subject string, scopes []string) (string, error) {
	payload, err := i.createPayload(subject, scopes)
	if err != nil {
		return "", err
	}
	token, err := i.keyPair.Sign(payload)
	if err != nil {
		return "", err
	}
	return token, nil
}

func (i *TokenIssuer) ExpiresIn() int64 {
	return int64(i.ttl.Seconds())
}

func (i *TokenIssuer) createPayload(subject string, scopes []string) (JWTPayload, error) {
	if i == nil {
		return JWTPayload{}, ErrNilTokenIssuer
	}

	if i.keyPair == nil {
		return JWTPayload{}, ErrNilKeyPair
	}

	if i.audience == "" {
		return JWTPayload{}, ErrEmptyAudience
	}

	if i.issuer == "" {
		return JWTPayload{}, ErrEmptyIssuer
	}

	if i.ttl <= 0 {
		return JWTPayload{}, ErrNonPositiveTTL
	}

	if subject == "" {
		return JWTPayload{}, ErrEmptySubject
	}

	if len(scopes) < 1 {
		return JWTPayload{}, ErrEmptyScopesSlice
	}

	for _, scope := range scopes {
		if strings.TrimSpace(scope) == "" {
			return JWTPayload{}, ErrNoEmptyScopeInScopesSlice
		}
	}

	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return JWTPayload{}, err
	}
	jwtID := base64.RawURLEncoding.EncodeToString(idBytes[:])

	now := time.Now()

	payload := JWTPayload{
		Issuer:     i.issuer,
		Subject:    subject,
		Audience:   i.audience,
		Expiration: now.Add(i.ttl).Unix(),
		IssuedAt:   now.Unix(),
		NotBefore:  now.Unix(),
		JWTID:      jwtID,
		Scope:      strings.Join(scopes, " "),
	}

	return payload, nil
}
