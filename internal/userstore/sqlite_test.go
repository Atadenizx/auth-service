package userstore

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"batuhanatadeniz.com/auth-service/internal/database"
	"batuhanatadeniz.com/auth-service/internal/identity"
)

func setupTestUserRepository(t *testing.T) (*SQLiteUserRepository, context.Context) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	db, err := database.OpenSQLiteDB(dbPath)
	if err != nil {
		t.Fatalf("error during opening db: %v", err)
	}

	t.Cleanup(func() {
		db.Close()
	})

	ctx := context.Background()

	if err := database.RunMigrations(ctx, db); err != nil {
		t.Fatalf("error during running db migrations: %v", err)
	}

	return NewSQLiteUserRepository(db), ctx
}

func TestSQLiteUserRepository_CreateAndGetByID(t *testing.T) {
	userRepo, ctx := setupTestUserRepository(t)

	user := identity.User{
		ID:           "123",
		Email:        "ata@email.com",
		PasswordHash: "passHas",
		IsActive:     true,
	}

	err := userRepo.Create(ctx, user)
	if err != nil {
		t.Fatalf("error during user creation %v", err)
	}

	fetchedUser, err := userRepo.GetByID(ctx, user.ID)
	if err != nil {
		t.Fatalf("error during fetching user by id %v", err)
	}

	if user.ID != fetchedUser.ID {
		t.Fatalf("expected id %v, got %v", user.ID, fetchedUser.ID)
	}
}

func TestSQLiteUserRepository_GetByEmail(t *testing.T) {
	userRepo, ctx := setupTestUserRepository(t)

	user := identity.User{
		ID:           "123",
		Email:        "ata@email.com",
		PasswordHash: "passHas",
		IsActive:     true,
	}

	err := userRepo.Create(ctx, user)
	if err != nil {
		t.Fatalf("error during user creation %v", err)
	}

	fetchedUser, err := userRepo.GetByEmail(ctx, user.Email)
	if err != nil {
		t.Fatalf("error during fetching user by email %v", err)
	}

	if user.Email != fetchedUser.Email {
		t.Fatalf("expected email %v, got %v", user.Email, fetchedUser.Email)
	}
}

func TestSQLiteUserRepository_UserNotFound(t *testing.T) {
	userRepo, ctx := setupTestUserRepository(t)

	user := identity.User{
		ID:           "123",
		Email:        "ata@email.com",
		PasswordHash: "passHas",
		IsActive:     true,
	}

	err := userRepo.Create(ctx, user)
	if err != nil {
		t.Fatalf("error during user creation %v", err)
	}

	_, err = userRepo.GetByEmail(ctx, "unknown@email.com")
	if !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound, got %v", err)
	}

	_, err = userRepo.GetByID(ctx, "unknown-id")
	if !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound, got %v", err)
	}
}

func TestSQLiteUserRepository_DuplicateEmail(t *testing.T) {
	userRepo, ctx := setupTestUserRepository(t)

	user := identity.User{
		ID:           "123",
		Email:        "ata@email.com",
		PasswordHash: "passHas",
		IsActive:     true,
	}

	err := userRepo.Create(ctx, user)
	if err != nil {
		t.Fatalf("error during user creation %v", err)
	}

	duplicateUser := identity.User{
		ID:           "456",
		Email:        user.Email,
		PasswordHash: "anotherHash",
		IsActive:     true,
	}

	err = userRepo.Create(ctx, duplicateUser)
	if err == nil {
		t.Fatal("expected an error when creating a user with duplicate email")
	}
}
