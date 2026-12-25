package main

import (
	"context"
	"errors"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"batuhanatadeniz.com/auth-service/internal/database"
	"batuhanatadeniz.com/auth-service/internal/httpapi"
	"batuhanatadeniz.com/auth-service/internal/middleware"
	"batuhanatadeniz.com/auth-service/internal/oauth"
	"batuhanatadeniz.com/auth-service/internal/token"
)

type Application struct {
	Logger *slog.Logger
	Router http.Handler
}

func newApplication() (*Application, error) {
	// create logger
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))

	// register oauth clients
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

	// create auth code store
	codes := oauth.NewMemoryAuthorizationCodeStore()

	// create signing keys
	keyPair, err := token.GenerateKeyPair()
	if err != nil {
		return nil, err
	}

	// create jwks
	jwks, err := token.ConvertKeyPairsToJWKS([]*token.KeyPair{keyPair})
	if err != nil {
		return nil, err
	}

	// create token issuer
	tokenIssuer, err := token.NewTokenIssuer(
		keyPair,
		"http://localhost:8081", // we should get this from an env file
		"my-api",                // we should get this from env file
		time.Hour,               // get this from env file
	)
	if err != nil {
		return nil, err
	}

	meHandler := middleware.Authentication(
		keyPair.PublicKey,
		"http://localhost:8081",
		"my-api",
	)(http.HandlerFunc(httpapi.MeHandler))

	// create handlers
	authorizeHandler := middleware.DevAuth(
		httpapi.NewAuthorizationHandler(clients, codes),
	)

	jwksHandler := httpapi.NewJWKSHandler(jwks)

	tokenHandler := httpapi.NewTokenHandler(
		codes,
		tokenIssuer,
	)

	// create router
	router := httpapi.NewRouter(authorizeHandler, jwksHandler, tokenHandler, meHandler)

	return &Application{
		Logger: logger,
		Router: router,
	}, nil
}

func newHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              ":8081",
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func runHTTPServer(server *http.Server, logger *slog.Logger) error {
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

func run() error {
	// ensure data directory exists and init the db
	if err := os.MkdirAll("data", 0755); err != nil {
		return err
	}
	db, err := database.OpenSQLiteDB("data/identity.db")
	if err != nil {
		return err
	}
	defer db.Close()

	ctx := context.Background()

	// create the tables, if tables already there non will be created
	if err := database.RunMigrations(ctx, db); err != nil {
		return err
	}

	app, err := newApplication()
	if err != nil {
		return err
	}

	handler := middleware.CreateStack(
		middleware.Logging(app.Logger),
	)(app.Router)

	server := newHTTPServer(handler)

	return runHTTPServer(server, app.Logger)
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
