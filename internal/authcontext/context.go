package authcontext

import (
	"context"

	"batuhanatadeniz.com/auth-service/internal/token"
)

type userIDContextKey struct{}
type claimsContextKey struct{}

func WithAuthenticatedUser(ctx context.Context, userID string) context.Context {
	return context.WithValue(ctx, userIDContextKey{}, userID)
}

func AuthenticatedUserFromContext(ctx context.Context) (string, bool) {
	userID, ok := ctx.Value(userIDContextKey{}).(string)
	return userID, ok
}

func WithClaims(ctx context.Context, claims token.JWTPayload) context.Context {
	return context.WithValue(ctx, claimsContextKey{}, claims)
}

func ClaimsFromContext(ctx context.Context) (token.JWTPayload, bool) {
	claims, ok := ctx.Value(claimsContextKey{}).(token.JWTPayload)
	return claims, ok
}
