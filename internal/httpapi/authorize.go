package httpapi

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"

	"batuhanatadeniz.com/auth-service/internal/oauth"
)

type contextKey string

const userIDContextKey contextKey = "userID"

/*
Incoming req will look something like this

GET /oauth/authorize?
    response_type=code&
    client_id=web-client&
    redirect_uri=http://localhost:3000/callback&
    scope=openid%20profile&
    code_challenge=...&
    code_challenge_method=S256&
    state=random-client-value
*/

// WithAuthenticatedUser will be called by authentication middleware.
// For now, tests can use it to simulate an authenticated user.
func WithAuthenticatedUser(ctx context.Context, userID string) context.Context {
	return context.WithValue(ctx, userIDContextKey, userID)
}

type AuthorizationCodeIssuer interface {
	Issue(authorization oauth.AuthorizationCode) (string, error)
}

type AuthorizationHandler struct {
	clients ClientRegistry
	codes   AuthorizationCodeIssuer
}

type ClientRegistry interface {
	GetClient(clientID string) (oauth.Client, bool)
}

func NewAuthorizationHandler(clients ClientRegistry, codes AuthorizationCodeIssuer) *AuthorizationHandler {
	return &AuthorizationHandler{
		clients: clients,
		codes:   codes,
	}
}

func (h *AuthorizationHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()

	clientID := query.Get("client_id")
	redirectURI := query.Get("redirect_uri")
	responseType := query.Get("response_type")
	scopeParam := query.Get("scope")
	challenge := query.Get("code_challenge")
	challengeMethod := query.Get("code_challenge_method")
	state := query.Get("state")

	if clientID == "" || redirectURI == "" || responseType != "code" {
		http.Error(w, "invalid authorization request", http.StatusBadRequest)
		return
	}

	client, exists := h.clients.GetClient(clientID)
	if !exists {
		http.Error(w, "unknown client", http.StatusBadRequest)
		return
	}

	// Do not redirect anywhere until the redirect URI has been validated.
	if !client.AllowsRedirectURI(redirectURI) {
		http.Error(w, "invalid redirect URI", http.StatusBadRequest)
		return
	}

	// From this point onward, OAuth errors can safely be sent to this URI.
	redirectError := func(errorCode string) {
		params := url.Values{}
		params.Set("error", errorCode)

		if state != "" {
			params.Set("state", state)
		}

		target, err := url.Parse(redirectURI)
		if err != nil {
			http.Error(w, "invalid redirect URI", http.StatusBadRequest)
			return
		}

		target.RawQuery = mergeQuery(target.Query(), params).Encode()

		http.Redirect(w, r, target.String(), http.StatusFound)
	}

	if challengeMethod != "S256" || !validChallenge(challenge) {
		redirectError("invalid_request")
		return
	}

	scopes := strings.Fields(scopeParam)

	if !client.AllowsScopes(scopes) {
		redirectError("invalid_scope")
		return
	}

	userID, ok := r.Context().Value(userIDContextKey).(string)
	if !ok || userID == "" {
		// Temporary behavior until we implement browser login sessions.
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}

	code, err := h.codes.Issue(oauth.AuthorizationCode{
		ClientID:      client.ID,
		UserID:        userID,
		RedirectURI:   redirectURI,
		CodeChallenge: challenge,
		Scopes:        scopes,
	})
	if err != nil {
		http.Error(w, "could not issue authorization code", http.StatusInternalServerError)
		return
	}

	params := url.Values{}
	params.Set("code", code)

	if state != "" {
		params.Set("state", state)
	}

	target, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, "invalid redirect URI", http.StatusBadRequest)
		return
	}

	target.RawQuery = mergeQuery(target.Query(), params).Encode()

	http.Redirect(w, r, target.String(), http.StatusFound)
}

func validChallenge(challenge string) bool {
	if len(challenge) != 43 {
		return false
	}

	decoded, err := base64.RawURLEncoding.DecodeString(challenge)
	return err == nil && len(decoded) == 32
}

func mergeQuery(existing, additions url.Values) url.Values {
	for key, values := range additions {
		for _, value := range values {
			existing.Add(key, value)
		}
	}

	return existing
}
