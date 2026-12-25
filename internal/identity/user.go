package identity

import "time"

type User struct {
	ID              string
	Email           string
	PasswordHash    string
	EmailVerifiedAt *time.Time
	IsActive        bool
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// PasswordHash belongs in your internal domain model,
// but must never appear in registration or user-profile
// API responses.
