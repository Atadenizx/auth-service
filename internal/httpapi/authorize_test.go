package httpapi

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"batuhanatadeniz.com/auth-service/internal/authcontext"
	"batuhanatadeniz.com/auth-service/internal/oauth"
)

func TestAuthorizationEndpointIssuesCode(t *testing.T) {
	clients := oauth.NewMemoryClientRegistry()
	clients.Register(oauth.Client{
		ID:            "web-client",
		RedirectURIs:  []string{"http://localhost:3000/callback"},
		AllowedScopes: []string{"openid", "profile"},
	})

	codes := oauth.NewMemoryAuthorizationCodeStore()
	handler := NewAuthorizationHandler(clients, codes)

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := oauth.GenerateCodeChallenge(verifier)

	query := url.Values{}
	query.Set("response_type", "code")
	query.Set("client_id", "web-client")
	query.Set("redirect_uri", "http://localhost:3000/callback")
	query.Set("scope", "openid profile")
	query.Set("code_challenge", challenge)
	query.Set("code_challenge_method", "S256")
	query.Set("state", "test-state")

	request := httptest.NewRequest(
		http.MethodGet,
		"/oauth/authorize?"+query.Encode(),
		nil,
	)

	ctx := authcontext.WithAuthenticatedUser(request.Context(), "user-123")
	request = request.WithContext(ctx)

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusFound {
		t.Fatalf("expected redirect, got status %d: %s",
			response.Code, response.Body.String())
	}

	location, err := url.Parse(response.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}

	if location.Host != "localhost:3000" {
		t.Fatalf("unexpected redirect host: %s", location.Host)
	}

	if location.Query().Get("state") != "test-state" {
		t.Fatal("state was not preserved")
	}

	if location.Query().Get("code") == "" {
		t.Fatal("authorization code was not returned")
	}
}

func TestAuthorizationEndpointRejectsUnknownRedirectURI(t *testing.T) {
	clients := oauth.NewMemoryClientRegistry()
	clients.Register(oauth.Client{
		ID:            "web-client",
		RedirectURIs:  []string{"http://localhost:3000/callback"},
		AllowedScopes: []string{"openid"},
	})

	codes := oauth.NewMemoryAuthorizationCodeStore()
	handler := NewAuthorizationHandler(clients, codes)

	query := url.Values{}
	query.Set("response_type", "code")
	query.Set("client_id", "web-client")
	query.Set("redirect_uri", "http://attacker.example/callback")

	request := httptest.NewRequest(
		http.MethodGet,
		"/oauth/authorize?"+query.Encode(),
		nil,
	)

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", response.Code)
	}

	if response.Header().Get("Location") != "" {
		t.Fatal("server redirected to an unregistered URI")
	}
}
