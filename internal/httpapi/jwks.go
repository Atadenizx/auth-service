package httpapi

import (
	"encoding/json"
	"net/http"

	"batuhanatadeniz.com/auth-service/internal/token"
)

type JWKSHandler struct {
	JWKS token.JWKS
}

func NewJWKSHandler(jwks token.JWKS) *JWKSHandler {
	return &JWKSHandler{
		JWKS: jwks,
	}
}

func (h *JWKSHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	err := json.NewEncoder(w).Encode(h.JWKS)
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}

}
