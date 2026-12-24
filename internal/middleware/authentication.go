package middleware

import (
	"crypto/ed25519"
	"net/http"
	"strings"

	authcontext "batuhanatadeniz.com/auth-service/internal/authContext"
	"batuhanatadeniz.com/auth-service/internal/token"
)

func Authentication(
	publicKey ed25519.PublicKey,
	issuer string,
	audience string,
) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Authentication logic goes here
			parts := strings.Fields(r.Header.Get("Authorization"))

			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}

			claims, err := token.Verify(
				publicKey,
				parts[1],
				issuer,
				audience,
			)
			if err != nil {
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}

			ctx := authcontext.WithClaims(r.Context(), claims)
			r = r.WithContext(ctx)
			next.ServeHTTP(w, r)
		})
	}
}
