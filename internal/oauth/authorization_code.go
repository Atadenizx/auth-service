package oauth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"time"
)

const authorizationCodeTTL = 5 * time.Minute

var ErrInvalidAuthorizationCode = errors.New("invalid or expired authorization code")

type AuthorizationCode struct {
	ClientID      string
	UserID        string
	RedirectURI   string
	CodeChallenge string
	Scopes        []string
	ExpiresAt     time.Time
}

type MemoryAuthorizationCodeStore struct {
	mu    sync.Mutex
	codes map[[32]byte]AuthorizationCode
}

func NewMemoryAuthorizationCodeStore() *MemoryAuthorizationCodeStore {
	return &MemoryAuthorizationCodeStore{
		codes: make(map[[32]byte]AuthorizationCode),
	}
}

// raw auth code will not be stored, only the sha256 hash of it will be stored

func (s *MemoryAuthorizationCodeStore) Issue(authorization AuthorizationCode) (string, error) {
	var randomBytes [32]byte

	if _, err := rand.Read(randomBytes[:]); err != nil {
		return "", fmt.Errorf("generating authorization code: %w", err)
	}

	code := base64.RawURLEncoding.EncodeToString(randomBytes[:])
	codeHash := sha256.Sum256([]byte(code))

	// adds 5mins(ttl) to the time.now to the expires at
	authorization.ExpiresAt = time.Now().Add(authorizationCodeTTL)

	// Copy the slice so the caller cannot mutate our stored scopes.
	authorization.Scopes = append([]string(nil), authorization.Scopes...)

	s.mu.Lock()
	defer s.mu.Unlock()

	s.codes[codeHash] = authorization

	return code, nil
}

func (s *MemoryAuthorizationCodeStore) Consume(code string) (AuthorizationCode, error) {
	// make sha256 hash from the code we issued that the client has sent us back
	codeHash := sha256.Sum256([]byte(code))

	s.mu.Lock()
	defer s.mu.Unlock()

	authorization, exists := s.codes[codeHash]
	if !exists {
		return AuthorizationCode{}, ErrInvalidAuthorizationCode
	}

	// Delete before returning, so the code cannot be used again.
	delete(s.codes, codeHash)

	if time.Now().After(authorization.ExpiresAt) {
		return AuthorizationCode{}, ErrInvalidAuthorizationCode
	}

	authorization.Scopes = append([]string(nil), authorization.Scopes...)

	return authorization, nil
}
