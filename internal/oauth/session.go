package oauth

import (
	"errors"
	"sync"
	"time"
)

const sessionTTL = 120 * time.Minute // 120 mins

var (
	ErrSessionNotFound = errors.New("session not found")
	ErrSessionExpired  = errors.New("session expired")
	ErrSessionExists   = errors.New("session already exists")
	ErrInvalidUserID   = errors.New("invalid user ID")
)

type Session struct {
	UserID    string
	ExpiresAt time.Time
}

type SessionStore interface {
	GetSession(tokenHash [32]byte) (Session, error)
	CreateSession(tokenHash [32]byte, session Session) error
	DeleteSession(tokenHash [32]byte)
}

type MemorySessionStore struct {
	mu       sync.RWMutex
	sessions map[[32]byte]Session
}

func NewMemorySessionStore() *MemorySessionStore {
	return &MemorySessionStore{
		sessions: make(map[[32]byte]Session),
	}
}

func (s *MemorySessionStore) GetSession(tokenHash [32]byte) (Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	session, exists := s.sessions[tokenHash]

	if !exists {
		return Session{}, ErrSessionNotFound
	}
	// check for expiration
	if after := time.Now().After(session.ExpiresAt); after {
		delete(s.sessions, tokenHash)
		return Session{}, ErrSessionExpired
	}
	return session, nil
}

func (s *MemorySessionStore) CreateSession(tokenHash [32]byte, session Session) error {
	if session.UserID == "" {
		return ErrInvalidUserID
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	_, exists := s.sessions[tokenHash]
	if exists {
		return ErrSessionExists
	}

	session.ExpiresAt = time.Now().Add(sessionTTL)

	s.sessions[tokenHash] = session

	return nil
}

func (s *MemorySessionStore) DeleteSession(tokenHash [32]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.sessions, tokenHash)
}
