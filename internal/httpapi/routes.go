package httpapi

import (
	"encoding/json"
	"net/http"
)

func NewRouter(authorizeHandler, jwksHandler, tokenHandler, MeHandler http.Handler) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", healthHandler)

	mux.Handle("GET /.well-known/jwks.json", jwksHandler)

	mux.Handle("GET /oauth/authorize", authorizeHandler)
	mux.Handle("POST /oauth/token", tokenHandler)

	mux.Handle("GET /api/me", MeHandler)

	return mux
}

func healthHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	w.WriteHeader(http.StatusOK)

	json.NewEncoder(w).Encode(map[string]string{
		"status":  "healthy",
		"service": "identity-provider",
	})
}
