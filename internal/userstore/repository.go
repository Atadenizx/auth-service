package userstore

import (
	"context"
	"errors"

	"batuhanatadeniz.com/auth-service/internal/identity"
)

type UserRepository interface {
	Create(ctx context.Context, user identity.User) error

	GetByID(ctx context.Context, id string) (identity.User, error)

	GetByEmail(ctx context.Context, email string) (identity.User, error)
}

var ErrUserNotFound = errors.New("user not found")
