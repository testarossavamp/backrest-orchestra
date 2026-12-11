package portal

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Identity struct {
	Subject string `json:"subject"`
	Editor  bool   `json:"editor"`
	CSRF    string `json:"csrf"`
	Expires int64  `json:"expires"`
}
type Auth struct {
	Dev                                        bool
	Origin, ClientID, EditorGroup, ViewerGroup string
	Key                                        []byte
	OAuth                                      oauth2.Config
	Verifier                                   *oidc.IDTokenVerifier
}

func NewAuth(ctx context.Context, dev bool, origin, issuer, client, secret, key, editor, viewer string) (*Auth, error) {
	u, e := url.Parse(origin)
	if e != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return nil, errors.New("PUBLIC_URL must be an origin")
	}
	if dev {
		if u.Scheme != "http" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") {
			return nil, errors.New("dev mode requires loopback HTTP PUBLIC_URL")
		}
	} else if u.Scheme != "https" {
		return nil, errors.New("production PUBLIC_URL requires HTTPS")
	}
	a := &Auth{Dev: dev, Origin: strings.TrimRight(origin, "/"), ClientID: client, EditorGroup: editor, ViewerGroup: viewer, Key: []byte(key)}
	if dev {
		return a, nil
	}
	if len(key) < 32 || issuer == "" || client == "" || secret == "" || editor == "" || viewer == "" {
		return nil, errors.New("OIDC issuer/client/secret, viewer/editor groups and >=32-byte SESSION_KEY required")
	}
	provider, e := oidc.NewProvider(ctx, issuer)
	if e != nil {
		return nil, e
	}
	a.Verifier = provider.Verifier(&oidc.Config{ClientID: client})
	a.OAuth = oauth2.Config{ClientID: client, ClientSecret: secret, Endpoint: provider.Endpoint(), RedirectURL: a.Origin + "/auth/callback", Scopes: []string{oidc.ScopeOpenID, "profile", "email", "groups"}}
	return a, nil
}
func (a *Auth) sign(b []byte) string {
	mac := hmac.New(sha256.New, a.Key)
	mac.Write(b)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
func (a *Auth) seal(v any) string {
	b, _ := json.Marshal(v)
	payload := base64.RawURLEncoding.EncodeToString(b)
	return payload + "." + a.sign([]byte(payload))
}
func (a *Auth) open(raw string, v any) error {
	parts := strings.Split(raw, ".")
	if len(parts) != 2 || !hmac.Equal([]byte(parts[1]), []byte(a.sign([]byte(parts[0])))) {
		return errors.New("invalid signed cookie")
	}
	b, e := base64.RawURLEncoding.DecodeString(parts[0])
	if e != nil {
		return e
	}
	return json.Unmarshal(b, v)
}
func (a *Auth) cookie(w http.ResponseWriter, name, value string, max int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: !a.Dev, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: max})
}
func (a *Auth) Identity(r *http.Request) (Identity, error) {
	if a.Dev {
		return Identity{Subject: "local-dev", Editor: true, CSRF: "local-dev"}, nil
	}
	c, e := r.Cookie("orchestra_session")
	if e != nil {
		return Identity{}, errors.New("login required")
	}
	var identity Identity
	if e = a.open(c.Value, &identity); e != nil || identity.Expires <= time.Now().Unix() {
		return Identity{}, errors.New("session expired")
	}
	return identity, nil
}
func (a *Auth) ValidCSRF(r *http.Request) bool {
	identity, e := a.Identity(r)
	if e != nil || !equal(r.Header.Get("X-CSRF-Token"), identity.CSRF) {
		return false
	}
	return r.Header.Get("Origin") == a.Origin
}

type loginState struct {
	State, Nonce, Verifier string
	Expires                int64
}

func (a *Auth) Routes(m *http.ServeMux) {
	m.HandleFunc("GET /auth/login", func(w http.ResponseWriter, r *http.Request) {
		if a.Dev {
			http.Redirect(w, r, "/", 302)
			return
		}
		state := loginState{State: Token(), Nonce: Token(), Verifier: oauth2.GenerateVerifier(), Expires: time.Now().Add(10 * time.Minute).Unix()}
		a.cookie(w, "orchestra_login", a.seal(state), 600)
		http.Redirect(w, r, a.OAuth.AuthCodeURL(state.State, oidc.Nonce(state.Nonce), oauth2.S256ChallengeOption(state.Verifier)), 302)
	})
	m.HandleFunc("GET /auth/callback", func(w http.ResponseWriter, r *http.Request) {
		if a.Dev {
			http.Redirect(w, r, "/", 302)
			return
		}
		c, e := r.Cookie("orchestra_login")
		var state loginState
		if e != nil || a.open(c.Value, &state) != nil || state.Expires < time.Now().Unix() || !equal(state.State, r.URL.Query().Get("state")) {
			fail(w, 400, errors.New("invalid OIDC state"))
			return
		}
		a.cookie(w, "orchestra_login", "", -1)
		token, e := a.OAuth.Exchange(r.Context(), r.URL.Query().Get("code"), oauth2.VerifierOption(state.Verifier))
		if e != nil {
			fail(w, 401, errors.New("OIDC exchange failed"))
			return
		}
		raw, ok := token.Extra("id_token").(string)
		if !ok {
			fail(w, 401, errors.New("missing ID token"))
			return
		}
		id, e := a.Verifier.Verify(r.Context(), raw)
		if e != nil || !equal(id.Nonce, state.Nonce) {
			fail(w, 401, errors.New("invalid ID token"))
			return
		}
		var claims struct {
			Groups []string `json:"groups"`
		}
		if e = id.Claims(&claims); e != nil {
			fail(w, 401, errors.New("invalid groups claim"))
			return
		}
		editor, viewer := false, false
		for _, g := range claims.Groups {
			editor = editor || g == a.EditorGroup
			viewer = viewer || g == a.ViewerGroup
		}
		if !editor && !viewer {
			fail(w, 403, errors.New("portal group membership required"))
			return
		}
		expires := time.Now().Add(time.Hour)
		if id.Expiry.Before(expires) {
			expires = id.Expiry
		}
		identity := Identity{Subject: id.Subject, Editor: editor, CSRF: Token(), Expires: expires.Unix()}
		a.cookie(w, "orchestra_session", a.seal(identity), int(time.Until(expires).Seconds()))
		http.Redirect(w, r, "/", 302)
	})
	m.HandleFunc("POST /auth/logout", func(w http.ResponseWriter, r *http.Request) {
		if !a.ValidCSRF(r) {
			fail(w, 403, errors.New("invalid CSRF"))
			return
		}
		a.cookie(w, "orchestra_session", "", -1)
		jsonOut(w, 200, map[string]bool{"ok": true})
	})
}
