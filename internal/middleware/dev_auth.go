package middleware

import (
	"net/http"

	authcontext "batuhanatadeniz.com/auth-service/internal/authContext"
)

func DevAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := authcontext.WithAuthenticatedUser(r.Context(), "user-123")
		r = r.WithContext(ctx)
		next.ServeHTTP(w, r)
	})
}
