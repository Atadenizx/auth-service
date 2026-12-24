package httpapi

import (
	"encoding/json"
	"net/http"

	authcontext "batuhanatadeniz.com/auth-service/internal/authContext"
)

type MeResponse struct {
	Subject  string `json:"sub"`
	Issuer   string `json:"iss"`
	Audience string `json:"aud"`
	Scope    string `json:"scope"`
}

func MeHandler(w http.ResponseWriter, r *http.Request) {
	payload, ok := authcontext.ClaimsFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	response := MeResponse{
		Subject:  payload.Subject,
		Issuer:   payload.Issuer,
		Audience: payload.Audience,
		Scope:    payload.Scope,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}
