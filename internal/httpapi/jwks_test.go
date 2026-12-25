package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"batuhanatadeniz.com/auth-service/internal/token"
)

func createTestJWKS(t *testing.T) token.JWKS {
	t.Helper()

	keyPair, err := token.GenerateKeyPair()
	if err != nil {
		t.Fatalf("generating key pair: %v", err)
	}

	jwk, err := token.ConvertKeyPairToJWK(keyPair)
	if err != nil {
		t.Fatalf("converting key pair: %v", err)
	}

	return token.JWKS{
		Keys: []token.JWK{jwk},
	}
}

func TestJWKSHandler(t *testing.T) {
	jwks := createTestJWKS(t)

	handler := &JWKSHandler{
		JWKS: jwks,
	}

	req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}

	if contentType := rec.Header().Get("Content-Type"); contentType != "application/json" {
		t.Errorf("expected application/json, got %q", contentType)
	}

	var got token.JWKS
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decoding response JSON: %v", err)
	}

	if len(got.Keys) != 1 {
		t.Fatalf("expected 1 JWK, got %d", len(got.Keys))
	}

	if got.Keys[0].KID != jwks.Keys[0].KID {
		t.Errorf("expected KID %q, got %q", jwks.Keys[0].KID, got.Keys[0].KID)
	}

	if got.Keys[0].X != jwks.Keys[0].X {
		t.Error("public key does not match")
	}
}

func TestJWKSHandlerEmptyKeys(t *testing.T) {
	handler := &JWKSHandler{
		JWKS: token.JWKS{
			Keys: []token.JWK{},
		},
	}

	req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}

	var got token.JWKS
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decoding response JSON: %v", err)
	}

	if got.Keys == nil {
		t.Fatal("expected empty keys array, got nil")
	}

	if len(got.Keys) != 0 {
		t.Fatalf("expected 0 keys, got %d", len(got.Keys))
	}
}

func TestJWKSRouteMethodNotAllowed(t *testing.T) {
	handler := &JWKSHandler{
		JWKS: createTestJWKS(t),
	}

	router := NewRouter(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
		handler,
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
	)

	req := httptest.NewRequest(http.MethodPost, "/.well-known/jwks.json", nil)
	rec := httptest.NewRecorder()

	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected status 405, got %d", rec.Code)
	}
}
