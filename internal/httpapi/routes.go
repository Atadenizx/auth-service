package httpapi

import (
	"encoding/json"
	"net/http"
)

func NewRouter(authorizeHandler, jwksHandler, tokenHandler http.Handler) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", healthHandler)
	mux.Handle("GET /oauth/authorize", authorizeHandler)
	mux.Handle("GET /.well-known/jwks.json", jwksHandler)
	mux.Handle("POST /oauth/token", tokenHandler)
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
