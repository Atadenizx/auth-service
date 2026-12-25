package identityservice

import (
	"context"
	"errors"
	"testing"

	"batuhanatadeniz.com/auth-service/internal/identity"
	"batuhanatadeniz.com/auth-service/internal/password"
	"batuhanatadeniz.com/auth-service/internal/userstore"
	"github.com/google/uuid"
)

type fakeUserRepository struct {
	users     []identity.User
	lookupErr error
	createErr error
}

func (f *fakeUserRepository) Create(ctx context.Context, user identity.User) error {
	if f.createErr != nil {
		return f.createErr
	}

	f.users = append(f.users, user)
	return nil
}

func (f *fakeUserRepository) GetByID(ctx context.Context, id string) (identity.User, error) {
	for _, user := range f.users {
		if user.ID == id {
			return user, nil
		}
	}

	return identity.User{}, userstore.ErrUserNotFound
}

func (f *fakeUserRepository) GetByEmail(ctx context.Context, email string) (identity.User, error) {
	if f.lookupErr != nil {
		return identity.User{}, f.lookupErr
	}

	for _, user := range f.users {
		if user.Email == email {
			return user, nil
		}
	}

	return identity.User{}, userstore.ErrUserNotFound
}

func TestService_Register(t *testing.T) {
	repo := &fakeUserRepository{}
	service := NewService(repo)

	ctx := context.Background()

	user, err := service.Register(ctx, "  ATA@EMAIL.COM  ", "mySecurePassword123")
	if err != nil {
		t.Fatalf("unexpected registration error: %v", err)
	}

	if user.Email != "ata@email.com" {
		t.Errorf("expected normalized email ata@email.com, got %s", user.Email)
	}

	if _, err := uuid.Parse(user.ID); err != nil {
		t.Errorf("expected valid UUID, got %s", user.ID)
	}

	if !user.IsActive {
		t.Error("expected newly registered user to be active")
	}

	if user.CreatedAt.IsZero() || user.UpdatedAt.IsZero() {
		t.Error("expected creation and update timestamps to be populated")
	}

	if user.PasswordHash == "mySecurePassword123" {
		t.Error("password was stored without hashing")
	}

	matches, err := password.VerifyPasswordSecure(user.PasswordHash, "mySecurePassword123")
	if err != nil {
		t.Fatalf("password verification failed: %v", err)
	}

	if !matches {
		t.Error("stored password hash does not match original password")
	}

	if len(repo.users) != 1 {
		t.Errorf("expected 1 stored user, got %d", len(repo.users))
	}
}

func TestService_Register_InvalidEmail(t *testing.T) {
	repo := &fakeUserRepository{}
	service := NewService(repo)

	_, err := service.Register(context.Background(), "not-an-email", "password123")

	if !errors.Is(err, ErrInvalidEmail) {
		t.Errorf("expected ErrInvalidEmail, got %v", err)
	}

	if len(repo.users) != 0 {
		t.Error("expected no users to be created")
	}
}

func TestService_Register_EmailAlreadyExists(t *testing.T) {
	repo := &fakeUserRepository{
		users: []identity.User{
			{
				ID:    "existing-user",
				Email: "ata@email.com",
			},
		},
	}

	service := NewService(repo)

	_, err := service.Register(context.Background(), "ata@email.com", "password123")

	if !errors.Is(err, ErrEmailAlreadyExists) {
		t.Errorf("expected email already exists error, got %v", err)
	}

	if len(repo.users) != 1 {
		t.Errorf("expected 1 user, got %d", len(repo.users))
	}
}

func TestService_Register_RepositoryLookupFailure(t *testing.T) {
	repositoryErr := errors.New("database connection failed")

	repo := &fakeUserRepository{
		lookupErr: repositoryErr,
	}

	service := NewService(repo)

	_, err := service.Register(context.Background(), "ata@email.com", "password123")

	if !errors.Is(err, repositoryErr) {
		t.Errorf("expected repository error, got %v", err)
	}
}

func TestService_Register_CreationFailure(t *testing.T) {
	repo := &fakeUserRepository{
		createErr: errors.New("database insert failed"),
	}

	service := NewService(repo)

	_, err := service.Register(context.Background(), "ata@email.com", "password123")

	if !errors.Is(err, ErrFailedUserCreation) {
		t.Errorf("expected ErrFailedUserCreation, got %v", err)
	}
}

func TestService_Authenticate(t *testing.T) {
	repo := &fakeUserRepository{}
	service := NewService(repo)

	ctx := context.Background()
	rawPassword := "mySecurePassword123"

	hashedPassword, err := password.HashPasswordSecure(rawPassword)
	if err != nil {
		t.Fatalf("failed to hash password: %v", err)
	}

	user := identity.User{
		ID:           "123",
		Email:        "ata@email.com",
		PasswordHash: hashedPassword,
		IsActive:     true,
	}

	repo.users = append(repo.users, user)

	authenticatedUser, err := service.Authenticate(ctx, " ATA@EMAIL.COM ", rawPassword)
	if err != nil {
		t.Fatalf("unexpected authentication error: %v", err)
	}

	if authenticatedUser.ID != user.ID {
		t.Errorf("expected user ID %s, got %s", user.ID, authenticatedUser.ID)
	}
}

func TestService_Authenticate_WrongPassword(t *testing.T) {
	repo := &fakeUserRepository{}
	service := NewService(repo)

	hashedPassword, _ := password.HashPasswordSecure("correctPassword")

	repo.users = append(repo.users, identity.User{
		ID:           "123",
		Email:        "ata@email.com",
		PasswordHash: hashedPassword,
		IsActive:     true,
	})

	_, err := service.Authenticate(
		context.Background(),
		"ata@email.com",
		"wrongPassword",
	)

	if !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("expected ErrInvalidCredentials, got %v", err)
	}
}

func TestService_Authenticate_InactiveAccount(t *testing.T) {
	repo := &fakeUserRepository{}
	service := NewService(repo)

	hashedPassword, _ := password.HashPasswordSecure("correctPassword")

	repo.users = append(repo.users, identity.User{
		ID:           "123",
		Email:        "ata@email.com",
		PasswordHash: hashedPassword,
		IsActive:     false,
	})

	_, err := service.Authenticate(
		context.Background(),
		"ata@email.com",
		"correctPassword",
	)

	if !errors.Is(err, ErrInactiveAccount) {
		t.Errorf("expected ErrInactiveAccount, got %v", err)
	}
}
