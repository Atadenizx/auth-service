package identityservice

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"batuhanatadeniz.com/auth-service/internal/identity"
	"batuhanatadeniz.com/auth-service/internal/password"
	"batuhanatadeniz.com/auth-service/internal/userstore"
	"github.com/google/uuid"
)

var (
	ErrInvalidEmail       = errors.New("invalid email address")
	ErrEmailAlreadyExists = errors.New("email is already in use")
	ErrFailedUserCreation = errors.New("failed user creation")
	ErrInvalidCredentials = errors.New("invalid email or password")
	ErrInactiveAccount    = errors.New("inactive account")
)

type Service struct {
	users userstore.UserRepository
}

func NewService(users userstore.UserRepository) *Service {
	return &Service{
		users: users,
	}
}

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func isValidEmail(email string) bool {
	_, err := mail.ParseAddress(email)
	return err == nil
}

func (s *Service) Register(
	ctx context.Context,
	email string,
	rawPassword string,
) (identity.User, error) {
	email = normalizeEmail(email)
	if ok := isValidEmail(email); !ok {
		return identity.User{}, ErrInvalidEmail
	}

	id := uuid.NewString()

	hashedPswrd, err := password.HashPasswordSecure(rawPassword)
	if err != nil {
		return identity.User{}, ErrFailedUserCreation
	}

	_, err = s.users.GetByEmail(ctx, email)
	if err == nil {
		return identity.User{}, ErrEmailAlreadyExists
	}
	if !errors.Is(err, userstore.ErrUserNotFound) {
		return identity.User{}, fmt.Errorf("checking existing email: %w", err)
	}

	now := time.Now().UTC()

	newUser := identity.User{
		ID:           id,
		Email:        email,
		PasswordHash: hashedPswrd,
		IsActive:     true,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	err = s.users.Create(ctx, newUser)
	if err != nil {
		return identity.User{}, ErrFailedUserCreation
	}

	return newUser, nil
}

func (s *Service) Authenticate(
	ctx context.Context,
	email string,
	rawPassword string,
) (identity.User, error) {
	email = normalizeEmail(email)

	fetchedUser, err := s.users.GetByEmail(ctx, email)
	if err != nil {
		return identity.User{}, ErrInvalidCredentials
	}

	isValid, err := password.VerifyPasswordSecure(fetchedUser.PasswordHash, rawPassword)
	if err != nil {
		return identity.User{}, ErrInvalidCredentials
	}
	if !isValid {
		return identity.User{}, ErrInvalidCredentials
	}

	if !fetchedUser.IsActive {
		return identity.User{}, ErrInactiveAccount
	}

	return fetchedUser, nil
}
