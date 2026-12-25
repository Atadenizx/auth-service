package userstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"batuhanatadeniz.com/auth-service/internal/identity"
)

type SQLiteUserRepository struct {
	db *sql.DB
}

func NewSQLiteUserRepository(db *sql.DB) *SQLiteUserRepository {
	return &SQLiteUserRepository{
		db: db,
	}
}

func scanUser(row *sql.Row) (identity.User, error) {
	var user identity.User
	var createdAt, updatedAt string
	var emailVerifiedAt sql.NullString

	err := row.Scan(
		&user.ID,
		&user.Email,
		&user.PasswordHash,
		&emailVerifiedAt,
		&user.IsActive,
		&createdAt,
		&updatedAt,
	)

	if errors.Is(err, sql.ErrNoRows) {
		return identity.User{}, ErrUserNotFound
	}

	if err != nil {
		return identity.User{}, fmt.Errorf("scanning user: %w", err)
	}

	user.CreatedAt, err = time.Parse(time.RFC3339Nano, createdAt)
	if err != nil {
		return identity.User{}, fmt.Errorf("parsing creation time: %w", err)
	}

	user.UpdatedAt, err = time.Parse(time.RFC3339Nano, updatedAt)
	if err != nil {
		return identity.User{}, fmt.Errorf("parsing update time: %w", err)
	}

	if emailVerifiedAt.Valid {
		verifiedAt, err := time.Parse(time.RFC3339Nano, emailVerifiedAt.String)
		if err != nil {
			return identity.User{}, fmt.Errorf("parsing email verification time: %w", err)
		}
		user.EmailVerifiedAt = &verifiedAt
	}

	return user, nil
}

// r is for repository
func (r *SQLiteUserRepository) Create(ctx context.Context, user identity.User) error {
	query := `INSERT INTO users (
    id,
    email,
    password_hash,
    is_active,
    created_at,
    updated_at
)
VALUES (?, ?, ?, ?, ?, ?);`

	_, err := r.db.ExecContext(
		ctx,
		query,
		user.ID,
		user.Email,
		user.PasswordHash,
		user.IsActive,
		user.CreatedAt.UTC().Format(time.RFC3339Nano),
		user.UpdatedAt.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return fmt.Errorf("creating user: %w", err)
	}
	return nil
}

const getByIDStmnt = `
    SELECT id, email, password_hash, email_verified_at,
           is_active, created_at, updated_at
    FROM users
    WHERE id = ?
`

func (r *SQLiteUserRepository) GetByID(ctx context.Context, id string) (identity.User, error) {
	row := r.db.QueryRowContext(ctx, getByIDStmnt, id)
	return scanUser(row)
}

const getByEmailStmnt = `
    SELECT id, email, password_hash, email_verified_at,
           is_active, created_at, updated_at
    FROM users
    WHERE email = ?
`

func (r *SQLiteUserRepository) GetByEmail(ctx context.Context, email string) (identity.User, error) {
	row := r.db.QueryRowContext(ctx, getByEmailStmnt, email)
	return scanUser(row)
}

var _ UserRepository = (*SQLiteUserRepository)(nil)
