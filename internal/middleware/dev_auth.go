package middleware

import (
	"net/http"

	"batuhanatadeniz.com/auth-service/internal/httpapi"
)

func DevAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := httpapi.WithAuthenticatedUser(r.Context(), "user-123")
		r = r.WithContext(ctx)
		next.ServeHTTP(w, r)
	})
}
