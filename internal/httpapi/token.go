package httpapi

import (
	"encoding/json"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"strings"

	"batuhanatadeniz.com/auth-service/internal/oauth"
	"batuhanatadeniz.com/auth-service/internal/token"
)

const (
	grantTypeField      = "grant_type"
	codeField           = "code"
	redirectURIField    = "redirect_uri"
	clientIDField       = "client_id"
	codeVerifierField   = "code_verifier"
	acceptedGrantType   = "authorization_code"
	contentType         = "Content-Type"
	expectedContentType = "application/x-www-form-urlencoded"
	tokenType           = "Bearer"
)

var fieldsSlice = [5]string{grantTypeField, codeField, redirectURIField, clientIDField, codeVerifierField}

/*

successfull response should look like this:

	{
		"access_token": "<signed-jwt>",
		"token_type": "Bearer",
		"expires_in": 3600,
		"scope": "read profile"
	}

	grantType := r.PostFormValue(grantTypeField)
	code := r.PostFormValue(codeField)
	redirectURI := r.PostFormValue(redirectURIField)
	clientID := r.PostFormValue(clientIDField)
	codeVerifier := r.PostFormValue(codeVerifierField)
*/

type AuthorizationCodeConsumer interface {
	Consume(code string) (oauth.AuthorizationCode, error)
}

type TokenHandler struct {
	codes       AuthorizationCodeConsumer
	tokenIssuer *token.TokenIssuer
}

func NewTokenHandler(
	codes AuthorizationCodeConsumer,
	tokenIssuer *token.TokenIssuer,
) *TokenHandler {
	return &TokenHandler{
		codes:       codes,
		tokenIssuer: tokenIssuer,
	}
}

type TokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
	Scope       string `json:"scope"`
}

func (h *TokenHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	contentType := r.Header.Get(contentType)
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		http.Error(w, "error while parsing media type", http.StatusBadRequest)
		return
	}
	if mediaType != expectedContentType {
		http.Error(w, "invalid media type", http.StatusBadRequest)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	err = r.ParseForm()
	if err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
			return
		}

		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}

	fieldsMap := make(map[string]string, 5)
	for _, field := range fieldsSlice {
		str := r.PostFormValue(field)
		if strings.TrimSpace(str) == "" {
			errStr := "invalid field " + field
			http.Error(w, errStr, http.StatusBadRequest)
			return
		}
		if field == grantTypeField && str != acceptedGrantType {
			http.Error(w, "invalid grant type", http.StatusBadRequest)
			return
		}
		fieldsMap[field] = str
	}

	authorization, err := h.codes.Consume(fieldsMap[codeField])
	if err != nil {
		http.Error(w, "invalid grant", http.StatusBadRequest)
		return
	}

	if authorization.ClientID != fieldsMap[clientIDField] {
		http.Error(w, "invalid clientID", http.StatusBadRequest)
		return
	}

	if authorization.RedirectURI != fieldsMap[redirectURIField] {
		http.Error(w, "invalid redrect URI", http.StatusBadRequest)
		return
	}

	ok := oauth.VerifyCodeChallenge(fieldsMap[codeVerifierField], authorization.CodeChallenge)
	if !ok {
		http.Error(w, "invalid code challange", http.StatusBadRequest)
		return
	}

	accessToken, err := h.tokenIssuer.Issue(authorization.UserID, authorization.Scopes)
	if err != nil {
		http.Error(w, "error while issuing token", http.StatusInternalServerError)
		return
	}

	response := TokenResponse{
		AccessToken: accessToken,
		TokenType:   tokenType,
		ExpiresIn:   h.tokenIssuer.ExpiresIn(),
		Scope:       strings.Join(authorization.Scopes, " "),
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	err = json.NewEncoder(w).Encode(response)
	if err != nil {
		slog.Error("failed to encode token response", "error", err)
		return
	}
}
