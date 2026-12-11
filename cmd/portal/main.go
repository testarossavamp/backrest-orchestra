package main

import (
	"backrest-orchestra/internal/portal"
	"backrest-orchestra/internal/store"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func run() error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	dev := os.Getenv("DEV_MODE") == "true"
	listen := env("LISTEN_ADDR", "127.0.0.1:8080")
	if dev {
		host, _, e := net.SplitHostPort(listen)
		if e != nil {
			return e
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return errors.New("DEV_MODE requires loopback LISTEN_ADDR")
		}
	}
	authCtx, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	var auth *portal.Auth
	var e error
	mode := env("AUTH_MODE", "local")
	switch {
	case dev:
		auth, e = portal.NewAuth(authCtx, true, env("PUBLIC_URL", "http://127.0.0.1:8080"), "", "", "", "", "", "")
	case mode == "local":
		auth, e = portal.NewLocalAuth(env("PUBLIC_URL", "http://127.0.0.1:8080"), os.Getenv("SESSION_KEY"), env("ADMIN_USERNAME", "admin"), os.Getenv("ADMIN_PASSWORD"), os.Getenv("ADMIN_PASSWORD_HASH"))
	case mode == "oidc":
		auth, e = portal.NewAuth(authCtx, dev, env("PUBLIC_URL", "http://127.0.0.1:8080"), os.Getenv("OIDC_ISSUER"), os.Getenv("OIDC_CLIENT_ID"), os.Getenv("OIDC_CLIENT_SECRET"), os.Getenv("SESSION_KEY"), env("OIDC_EDITOR_GROUP", "backrest-editors"), env("OIDC_VIEWER_GROUP", "backrest-viewers"))
	default:
		return errors.New("AUTH_MODE must be local or oidc")
	}

	if e != nil {
		return e
	}
	var db *store.Store
	if os.Getenv("DATABASE_URL") == "" {
		if !dev {
			return errors.New("DATABASE_URL required")
		}
		db = store.Memory()
		slog.Warn("development mode: unauthenticated, in-memory state")
	} else {
		db, e = store.Open(authCtx, os.Getenv("DATABASE_URL"))
		if e != nil {
			return e
		}
	}
	defer db.Close()
	credentialsKey := os.Getenv("CREDENTIALS_KEY")
	if credentialsKey == "" && dev && os.Getenv("DATABASE_URL") == "" {
		raw := make([]byte, 32)
		if _, e = rand.Read(raw); e != nil {
			return e
		}
		credentialsKey = base64.StdEncoding.EncodeToString(raw)
		slog.Warn("ephemeral credential encryption key for in-memory development")
	}
	box, e := portal.NewSecretBox(credentialsKey)
	if e != nil {
		return e
	}
	p := &portal.Portal{Store: db, Auth: auth, Secrets: box}
	srv := &http.Server{Addr: listen, Handler: p.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				cleanCtx, done := context.WithTimeout(ctx, 20*time.Second)
				if e := p.Sweep(cleanCtx); e != nil {
					slog.Error("history cleanup failed", "error", e)
				}
				done()
			}
		}
	}()
	go func() {
		<-ctx.Done()
		stopCtx, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		srv.Shutdown(stopCtx)
	}()
	slog.Info("portal listening", "address", listen)
	e = srv.ListenAndServe()
	if errors.Is(e, http.ErrServerClosed) {
		return nil
	}
	return e
}
func main() {
	if e := run(); e != nil {
		slog.Error("portal stopped", "error", e)
		os.Exit(1)
	}
}
