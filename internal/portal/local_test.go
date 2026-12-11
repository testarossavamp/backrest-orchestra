package portal

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"backrest-orchestra/internal/model"
)

func TestLocalLoginSessionAndLogout(t *testing.T) {
	a, e := NewLocalAuth("http://127.0.0.1:8080", Token(), "admin", "test-password-123", "")
	if e != nil {
		t.Fatal(e)
	}
	mux := http.NewServeMux()
	a.Routes(mux)
	login := func(password, origin string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(map[string]string{"username": "admin", "password": password})
		r := httptest.NewRequest("POST", "/auth/login", bytes.NewReader(b))
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	if w := login("bad", "http://127.0.0.1:8080"); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := login("test-password-123", "https://evil.example"); w.Code != 403 {
		t.Fatal("login CSRF accepted")
	}
	w := login("test-password-123", "http://127.0.0.1:8080")
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].Secure {
		t.Fatal("invalid local session cookie")
	}
	r := httptest.NewRequest("GET", "/api/v1/state", nil)
	r.AddCookie(cookies[0])
	id, e := a.Identity(r)
	if e != nil || id.Subject != "admin" || !id.Editor || id.CSRF == "" {
		t.Fatal("invalid session", e)
	}
	r = httptest.NewRequest("POST", "/auth/logout", nil)
	r.AddCookie(cookies[0])
	r.Header.Set("Origin", a.Origin)
	r.Header.Set("X-CSRF-Token", id.CSRF)
	out := httptest.NewRecorder()
	mux.ServeHTTP(out, r)
	if out.Code != 200 || out.Result().Cookies()[0].MaxAge != -1 {
		t.Fatal("logout did not clear session")
	}
	expired := id
	expired.Expires = time.Now().Add(-time.Hour).Unix()
	r = httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: "orchestra_session", Value: a.seal(expired)})
	if _, e = a.Identity(r); e == nil {
		t.Fatal("expired session accepted")
	}
	if bytes.Contains(a.PasswordHash, []byte("test-password-123")) {
		t.Fatal("plaintext password retained")
	}
	for i := 0; i < 22; i++ {
		w = login("bad", a.Origin)
	}
	if w.Code != 429 {
		t.Fatal("login rate limit missing")
	}
}
func TestLocalAuthConfiguration(t *testing.T) {
	key := Token()
	for _, tc := range []struct{ origin, password string }{{"https://example.net", "short"}, {"http://example.net", "long-password-123"}} {
		if _, e := NewLocalAuth(tc.origin, key, "admin", tc.password, ""); e == nil {
			t.Fatal("invalid local config accepted")
		}
	}
	a, e := NewLocalAuth("https://example.net", key, "admin", "long-password-123", "")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = NewLocalAuth("https://example.net", key, "admin", "", string(a.PasswordHash)); e != nil {
		t.Fatal(e)
	}
}
func TestTextCredentialsEncryptedScopedAndRedacted(t *testing.T) {
	p, h := setup(t)
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	box, e := NewSecretBox(key)
	if e != nil {
		t.Fatal(e)
	}
	p.Secrets = box
	tokenA := enroll(t, h, "node-a")
	tokenB := enroll(t, h, "node-b")
	post := func(route string, in any, want int) {
		t.Helper()
		w := request(t, h, "POST", "/api/v1/"+route, "", "", in)
		if w.Code != want {
			t.Fatalf("%s: %d %s", route, w.Code, w.Body.String())
		}
	}
	post("profiles", map[string]string{"id": "s3", "endpoint": "https://storage.yandexcloud.net", "bucket": "backups", "access_key": "access-text-123", "secret_key": "secret-text-456"}, 200)
	post("repositories", map[string]string{"id": "repo", "server_id": "node-a", "profile_id": "s3", "prefix": "lab/node-a", "password": "restic-text-789"}, 200)
	post("plans", model.Plan{ID: "data", RepositoryID: "repo", Paths: []string{"/srv/data"}, Cron: "0 2 * * *", Timezone: "UTC", KeepLast: 14}, 200)
	post("assignments", model.Assignment{ServerID: "node-a", PlanIDs: []string{"data"}}, 200)
	state, _ := p.Store.Read(context.Background())
	stored, _ := json.Marshal(state)
	ui := request(t, h, "GET", "/api/v1/state", "", "", nil)
	desired := request(t, h, "GET", "/api/v1/agent/desired", tokenA, "node-a", nil)
	for _, plain := range []string{"access-text-123", "secret-text-456", "restic-text-789"} {
		for _, b := range [][]byte{stored, ui.Body.Bytes(), desired.Body.Bytes()} {
			if bytes.Contains(b, []byte(plain)) {
				t.Fatal("plaintext leaked")
			}
		}
	}
	secrets := request(t, h, "GET", "/api/v1/agent/secrets", tokenA, "node-a", nil)
	if secrets.Code != 200 || !strings.Contains(secrets.Body.String(), "restic-text-789") {
		t.Fatal(secrets.Body.String())
	}
	other := request(t, h, "GET", "/api/v1/agent/secrets", tokenB, "node-b", nil)
	if strings.TrimSpace(other.Body.String()) != "{}" {
		t.Fatal("unassigned server got credentials")
	}
	post("assignments", model.Assignment{ServerID: "node-a", PlanIDs: []string{}}, 200)
	secrets = request(t, h, "GET", "/api/v1/agent/secrets", tokenA, "node-a", nil)
	if strings.TrimSpace(secrets.Body.String()) != "{}" {
		t.Fatal("removed assignment retained access")
	}
	ref := state.Profiles["s3"].SecretKeyRef
	state.Secrets[ref] = state.Secrets[state.Profiles["s3"].AccessKeyRef]
	if _, e = box.get(&state, ref); e == nil {
		t.Fatal("ciphertext substitution accepted")
	}
	wrong, _ := NewSecretBox(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32)))
	if _, e = wrong.get(&state, state.Repositories["repo"].PasswordRef); e == nil {
		t.Fatal("wrong master key accepted")
	}
	post("profiles", map[string]string{"id": "steal", "endpoint": "https://s3.example.net", "bucket": "backups", "access_key_ref": ref, "secret_key_ref": "file:/test"}, 400)
}

func TestLocalPortalRequiresLogin(t *testing.T) {
	p, _ := setup(t)
	auth, e := NewLocalAuth("http://127.0.0.1:8080", Token(), "admin", "test-password-123", "")
	if e != nil {
		t.Fatal(e)
	}
	p.Auth = auth
	h := p.Handler()
	if w := request(t, h, "GET", "/api/v1/state", "", "", nil); w.Code != 401 {
		t.Fatal("anonymous access accepted")
	}
	w := request(t, h, "POST", "/auth/login", "", "", map[string]string{"username": "admin", "password": "test-password-123"})
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	cookie := w.Result().Cookies()[0]
	r := httptest.NewRequest("GET", "/api/v1/state", nil)
	r.AddCookie(cookie)
	out := httptest.NewRecorder()
	h.ServeHTTP(out, r)
	if out.Code != 200 {
		t.Fatal(out.Body.String())
	}
	var public struct {
		Identity Identity `json:"identity"`
	}
	json.Unmarshal(out.Body.Bytes(), &public)
	body := []byte(`{"external_id":"local-node"}`)
	r = httptest.NewRequest("POST", "/api/v1/bootstrap", bytes.NewReader(body))
	r.AddCookie(cookie)
	r.Header.Set("Origin", auth.Origin)
	r.Header.Set("X-CSRF-Token", public.Identity.CSRF)
	out = httptest.NewRecorder()
	h.ServeHTTP(out, r)
	if out.Code != 200 {
		t.Fatal(out.Body.String())
	}
	r = httptest.NewRequest("POST", "/api/v1/bootstrap", bytes.NewReader(body))
	r.AddCookie(cookie)
	out = httptest.NewRecorder()
	h.ServeHTTP(out, r)
	if out.Code != 403 {
		t.Fatal("local session bypassed CSRF")
	}
}
