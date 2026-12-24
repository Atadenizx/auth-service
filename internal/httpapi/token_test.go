package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"batuhanatadeniz.com/auth-service/internal/oauth"
	"batuhanatadeniz.com/auth-service/internal/token"
)

const (
	testClientID    = "web-client"
	testUserID      = "user-123"
	testRedirectURI = "http://localhost:3000/callback"
	testIssuer      = "http://localhost:8081"
	testAudience    = "my-api"
	testTTL         = time.Hour
)

type tokenTestFixture struct {
	handler  *TokenHandler
	store    *oauth.MemoryAuthorizationCodeStore
	verifier string
	keyPair  *token.KeyPair
}

func newTokenTestFixture(t *testing.T) *tokenTestFixture {
	t.Helper()

	keyPair, err := token.GenerateKeyPair()
	if err != nil {
		t.Fatalf("generating key pair: %v", err)
	}

	issuer, err := token.NewTokenIssuer(
		keyPair,
		testIssuer,
		testAudience,
		testTTL,
	)
	if err != nil {
		t.Fatalf("creating token issuer: %v", err)
	}

	store := oauth.NewMemoryAuthorizationCodeStore()

	handler := NewTokenHandler(store, issuer)

	verifier, err := oauth.GenerateCodeVerifier()
	if err != nil {
		t.Fatalf("generating PKCE verifier: %v", err)
	}

	return &tokenTestFixture{
		handler:  handler,
		store:    store,
		verifier: verifier,
		keyPair:  keyPair,
	}
}

func (f *tokenTestFixture) issueAuthorizationCode(t *testing.T) string {
	t.Helper()

	code, err := f.store.Issue(oauth.AuthorizationCode{
		ClientID:      testClientID,
		UserID:        testUserID,
		RedirectURI:   testRedirectURI,
		CodeChallenge: oauth.GenerateCodeChallenge(f.verifier),
		Scopes:        []string{"openid", "profile"},
	})
	if err != nil {
		t.Fatalf("issuing authorization code: %v", err)
	}

	return code
}

func makeTokenRequest(
	handler http.Handler,
	values url.Values,
) *httptest.ResponseRecorder {
	request := httptest.NewRequest(
		http.MethodPost,
		"/oauth/token",
		strings.NewReader(values.Encode()),
	)

	request.Header.Set(
		"Content-Type",
		"application/x-www-form-urlencoded",
	)

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)

	return recorder
}

func validTokenRequest(code, verifier string) url.Values {
	values := url.Values{}

	values.Set("grant_type", "authorization_code")
	values.Set("code", code)
	values.Set("redirect_uri", testRedirectURI)
	values.Set("client_id", testClientID)
	values.Set("code_verifier", verifier)

	return values
}

// Test successful token issuance and JWT verification.
func TestTokenHandler_Success(t *testing.T) {
	fixture := newTokenTestFixture(t)

	code := fixture.issueAuthorizationCode(t)

	response := makeTokenRequest(
		fixture.handler,
		validTokenRequest(code, fixture.verifier),
	)

	if response.Code != http.StatusOK {
		t.Fatalf(
			"expected status %d, got %d: %s",
			http.StatusOK,
			response.Code,
			response.Body.String(),
		)
	}

	if response.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("unexpected content type: %s",
			response.Header().Get("Content-Type"))
	}

	var tokenResponse TokenResponse

	if err := json.Unmarshal(response.Body.Bytes(), &tokenResponse); err != nil {
		t.Fatalf("decoding token response: %v", err)
	}

	if tokenResponse.AccessToken == "" {
		t.Fatal("access token is empty")
	}

	if tokenResponse.TokenType != "Bearer" {
		t.Errorf("expected Bearer, got %q", tokenResponse.TokenType)
	}

	if tokenResponse.ExpiresIn != int64(time.Hour.Seconds()) {
		t.Errorf("unexpected expires_in: %d", tokenResponse.ExpiresIn)
	}

	if tokenResponse.Scope != "openid profile" {
		t.Errorf("unexpected scope: %q", tokenResponse.Scope)
	}

	// Verify the actual JWT signature and claims.
	keyPair, err := token.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_ = keyPair

	claims, err := token.Verify(
		fixture.keyPair.PublicKey,
		tokenResponse.AccessToken,
		testIssuer,
		testAudience,
	)
	if err != nil {
		t.Fatalf("JWT verification failed: %v", err)
	}

	if claims.Subject != testUserID {
		t.Errorf("expected subject %q, got %q", testUserID, claims.Subject)
	}

	if claims.Scope != "openid profile" {
		t.Errorf("unexpected JWT scope: %q", claims.Scope)
	}
}

// Test that an invalid authorization code is rejected.
func TestTokenHandler_InvalidCode(t *testing.T) {
	fixture := newTokenTestFixture(t)

	values := validTokenRequest("not-a-real-code", fixture.verifier)

	response := makeTokenRequest(fixture.handler, values)

	if response.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", response.Code)
	}
}

// Test client ID binding.
func TestTokenHandler_WrongClientID(t *testing.T) {
	fixture := newTokenTestFixture(t)

	code := fixture.issueAuthorizationCode(t)
	values := validTokenRequest(code, fixture.verifier)
	values.Set("client_id", "another-client")

	response := makeTokenRequest(fixture.handler, values)

	if response.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", response.Code)
	}
}

// Test redirect URI binding.
func TestTokenHandler_WrongRedirectURI(t *testing.T) {
	fixture := newTokenTestFixture(t)

	code := fixture.issueAuthorizationCode(t)
	values := validTokenRequest(code, fixture.verifier)
	values.Set("redirect_uri", "http://attacker.example/callback")

	response := makeTokenRequest(fixture.handler, values)

	if response.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", response.Code)
	}
}

// Test PKCE verification.
func TestTokenHandler_WrongVerifier(t *testing.T) {
	fixture := newTokenTestFixture(t)

	code := fixture.issueAuthorizationCode(t)
	values := validTokenRequest(code, "incorrect-verifier")

	response := makeTokenRequest(fixture.handler, values)

	if response.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", response.Code)
	}
}

// A failed redemption must still consume the authorization code.
func TestTokenHandler_FailedRedemptionConsumesCode(t *testing.T) {
	fixture := newTokenTestFixture(t)

	code := fixture.issueAuthorizationCode(t)

	// First attempt: wrong verifier.
	badRequest := validTokenRequest(code, "incorrect-verifier")

	firstResponse := makeTokenRequest(fixture.handler, badRequest)

	if firstResponse.Code != http.StatusBadRequest {
		t.Fatalf("expected first attempt to fail, got %d", firstResponse.Code)
	}

	// Second attempt: correct verifier, but code has already been consumed.
	goodRequest := validTokenRequest(code, fixture.verifier)

	secondResponse := makeTokenRequest(fixture.handler, goodRequest)

	if secondResponse.Code != http.StatusBadRequest {
		t.Errorf("expected second attempt to fail, got %d", secondResponse.Code)
	}
}

// Test that successfully redeemed codes cannot be reused.
func TestTokenHandler_CodeReuse(t *testing.T) {
	fixture := newTokenTestFixture(t)

	code := fixture.issueAuthorizationCode(t)
	values := validTokenRequest(code, fixture.verifier)

	firstResponse := makeTokenRequest(fixture.handler, values)

	if firstResponse.Code != http.StatusOK {
		t.Fatalf("first redemption failed: %d", firstResponse.Code)
	}

	secondResponse := makeTokenRequest(fixture.handler, values)

	if secondResponse.Code != http.StatusBadRequest {
		t.Errorf("expected reused code to fail, got %d", secondResponse.Code)
	}
}

// Test unsupported grant type.
func TestTokenHandler_UnsupportedGrantType(t *testing.T) {
	fixture := newTokenTestFixture(t)

	code := fixture.issueAuthorizationCode(t)
	values := validTokenRequest(code, fixture.verifier)
	values.Set("grant_type", "client_credentials")

	response := makeTokenRequest(fixture.handler, values)

	if response.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", response.Code)
	}
}

// Test missing required parameters.
func TestTokenHandler_MissingField(t *testing.T) {
	fixture := newTokenTestFixture(t)

	code := fixture.issueAuthorizationCode(t)
	values := validTokenRequest(code, fixture.verifier)
	values.Del("client_id")

	response := makeTokenRequest(fixture.handler, values)

	if response.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", response.Code)
	}
}

// Test invalid content type.
func TestTokenHandler_InvalidContentType(t *testing.T) {
	fixture := newTokenTestFixture(t)

	request := httptest.NewRequest(
		http.MethodPost,
		"/oauth/token",
		strings.NewReader("{}"),
	)

	request.Header.Set("Content-Type", "application/json")

	recorder := httptest.NewRecorder()
	fixture.handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", recorder.Code)
	}
}

// Test request body size limit.
func TestTokenHandler_BodyTooLarge(t *testing.T) {
	fixture := newTokenTestFixture(t)

	body := strings.Repeat("a", (1<<20)+1)

	request := httptest.NewRequest(
		http.MethodPost,
		"/oauth/token",
		strings.NewReader(body),
	)

	request.Header.Set(
		"Content-Type",
		"application/x-www-form-urlencoded",
	)

	recorder := httptest.NewRecorder()
	fixture.handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("expected 413, got %d", recorder.Code)
	}
}
