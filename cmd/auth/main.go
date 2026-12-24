package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"batuhanatadeniz.com/auth-service/internal/httpapi"
	"batuhanatadeniz.com/auth-service/internal/oauth"
	"batuhanatadeniz.com/auth-service/internal/token"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))

	clients := oauth.NewMemoryClientRegistry()
	clients.Register(oauth.Client{
		ID: "web-client",
		RedirectURIs: []string{
			"http://localhost:3000/callback",
		},
		AllowedScopes: []string{
			"openid",
			"profile",
			"email",
		},
	})

	codes := oauth.NewMemoryAuthorizationCodeStore()

	authorizeHandler := httpapi.NewAuthorizationHandler(clients, codes)

	keyPair, err := token.GenerateKeyPair()
	if err != nil {
		return fmt.Errorf("generating signing key: %w", err)
	}
	jwks, err := token.ConvertKeyPairsToJWKS([]*token.KeyPair{keyPair})
	if err != nil {
		return fmt.Errorf("creating JWKS: %w", err)
	}
	jwksHandler := httpapi.NewJWKSHandler(jwks)

	authorizationCodeStore := oauth.NewMemoryAuthorizationCodeStore()
	tokenIssuer, err := token.NewTokenIssuer(
		keyPair,
		"http://localhost:8081", // we should get this from an env file
		"my-api",                // we should get this from env file
		time.Hour,               // get this from env file
	)

	tokenHandler := httpapi.NewTokenHandler(
		authorizationCodeStore,
		tokenIssuer,
	)

	server := &http.Server{
		Addr:              ":8081",
		Handler:           httpapi.NewRouter(authorizeHandler, jwksHandler, tokenHandler),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	serverErrors := make(chan error, 1)
	go func() {
		logger.Info("Identity provider starting", "port", 8081)
		serverErrors <- server.ListenAndServe()
	}()

	select {
	case err := <-serverErrors:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}

	case <-ctx.Done():
		logger.Info("Shutting down server")

		shutdownCtx, cancel := context.WithTimeout(
			context.Background(),
			5*time.Second,
		)
		defer cancel()

		return server.Shutdown(shutdownCtx)
	}

	return nil
}
