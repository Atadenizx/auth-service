package oauth

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func newTestSessionStore() *MemorySessionStore {
	return NewMemorySessionStore()
}

func testTokenHash() [32]byte {
	// Dummy hash for testing purposes.
	// This is NOT how production session tokens should be generated.
	return [32]byte{1, 2, 3, 4}
}

func TestCreateSession(t *testing.T) {
	store := newTestSessionStore()
	hash := testTokenHash()

	original := Session{
		UserID: "user-123",
	}

	err := store.CreateSession(hash, original)
	if err != nil {
		t.Fatalf("failed to create session: %v", err)
	}

	consumed, err := store.GetSession(hash)
	if err != nil {
		t.Fatalf("failed to fetch session: %v", err)
	}

	if consumed.UserID != original.UserID {
		t.Errorf("expected user ID %q, got %q",
			original.UserID, consumed.UserID)
	}

	if time.Now().After(consumed.ExpiresAt) {
		t.Errorf("expires at is in the future")
	}
}

func TestCreateSessionRejectsEmptyUserID(t *testing.T) {
	store := newTestSessionStore()

	err := store.CreateSession(testTokenHash(), Session{})
	if !errors.Is(err, ErrInvalidUserID) {
		t.Errorf("expected ErrInvalidUserID, got %v", err)
	}
}

func TestCreateSessionRejectsDuplicateHash(t *testing.T) {
	store := newTestSessionStore()
	hash := testTokenHash()

	err := store.CreateSession(hash, Session{
		UserID: "ata-123",
	})
	if err != nil {
		t.Fatalf("failed to create session: %v", err)
	}

	err = store.CreateSession(hash, Session{
		UserID: "ata-123",
	})
	if !errors.Is(err, ErrSessionExists) {
		t.Fatalf("expected ErrSessionExists, got %v", err)
	}
}

func TestGetSessionNotFound(t *testing.T) {
	store := newTestSessionStore()

	_, err := store.GetSession(testTokenHash())
	if !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound, got %v", err)
	}
}

func TestGetSessionExpired(t *testing.T) {
	store := newTestSessionStore()
	hash := testTokenHash()

	store.sessions[hash] = Session{
		UserID:    "user-123",
		ExpiresAt: time.Now().Add(-time.Minute),
	}

	_, err := store.GetSession(hash)
	t.Logf("first error: %v", err)
	if !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("expected ErrSessionExpired, got %v", err)
	}

	_, err = store.GetSession(hash)
	t.Logf("second error: %v", err)
	if !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound, got %v", err)
	}

}

func TestDeleteSession(t *testing.T) {
	store := newTestSessionStore()
	hash := testTokenHash()

	_ = store.CreateSession(hash, Session{
		UserID: "ata123",
	})

	store.DeleteSession(hash)
	store.DeleteSession(hash)

	_, err := store.GetSession(hash)
	if !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound, got %v", err)
	}
}

func TestConcurrentCreateSession(t *testing.T) {
	store := newTestSessionStore()
	hash := testTokenHash()

	const goroutines = 100

	var wg sync.WaitGroup
	var successCount int
	var mu sync.Mutex

	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := store.CreateSession(hash, Session{
				UserID: "ata123",
			})
			if err == nil {
				mu.Lock()
				successCount++
				mu.Unlock()
			}
		}()
	}

	wg.Wait()

	if successCount != 1 {
		t.Fatal("expected success count 1, got", successCount)
	}
}
