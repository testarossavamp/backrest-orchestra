package portal

import (
	"backrest-orchestra/internal/model"
	"backrest-orchestra/internal/store"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func setup(t *testing.T) (*Portal, http.Handler) {
	t.Helper()
	a, e := NewAuth(context.Background(), true, "http://127.0.0.1:8080", "", "", "", "", "", "")
	if e != nil {
		t.Fatal(e)
	}
	p := &Portal{Store: store.Memory(), Auth: a}
	return p, p.Handler()
}
func request(t *testing.T, h http.Handler, method, path, token, id string, in any) *httptest.ResponseRecorder {
	t.Helper()
	b, _ := json.Marshal(in)
	r := httptest.NewRequest(method, path, bytes.NewReader(b))
	r.Header.Set("Origin", "http://127.0.0.1:8080")
	r.Header.Set("X-CSRF-Token", "local-dev")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	r.Header.Set("X-Server-ID", id)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func enroll(t *testing.T, h http.Handler, id string) string {
	t.Helper()
	w := request(t, h, "POST", "/api/v1/bootstrap", "", "", map[string]string{"external_id": id})
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	var b struct {
		Token string `json:"token"`
	}
	json.Unmarshal(w.Body.Bytes(), &b)
	credential := Token()
	in := map[string]string{"external_id": id, "name": id, "credential": credential}
	for i := 0; i < 2; i++ {
		w = request(t, h, "POST", "/api/v1/agent/register", b.Token, "", in)
		if w.Code != 200 {
			t.Fatalf("registration retry: %d %s", w.Code, w.Body.String())
		}
	}
	in["credential"] = Token()
	if w = request(t, h, "POST", "/api/v1/agent/register", b.Token, "", in); w.Code != 401 {
		t.Fatal("consumed bootstrap accepted new credential")
	}
	return credential
}
func TestEnrollmentIsolationRevocationAndRedaction(t *testing.T) {
	_, h := setup(t)
	a := enroll(t, h, "node-a")
	enroll(t, h, "node-b")
	if w := request(t, h, "GET", "/api/v1/agent/desired", a, "node-b", nil); w.Code != 401 {
		t.Fatal("cross-server credential accepted")
	}
	w := request(t, h, "GET", "/api/v1/state", "", "", nil)
	if bytes.Contains(w.Body.Bytes(), []byte(Hash(a))) || bytes.Contains(w.Body.Bytes(), []byte(a)) {
		t.Fatal("credential leaked")
	}
	request(t, h, "POST", "/api/v1/revoke", "", "", map[string]string{"id": "node-a"})
	if w = request(t, h, "GET", "/api/v1/agent/desired", a, "node-a", nil); w.Code != 401 {
		t.Fatal("revoked credential accepted")
	}
}
func TestRevisionValidationAndRetention(t *testing.T) {
	p, h := setup(t)
	credential := enroll(t, h, "node-a")
	enroll(t, h, "node-b")
	post := func(route string, in any, want int) {
		t.Helper()
		w := request(t, h, "POST", "/api/v1/"+route, "", "", in)
		if w.Code != want {
			t.Fatalf("%s: %d %s", route, w.Code, w.Body.String())
		}
	}
	post("profiles", model.S3Profile{ID: "s3", Endpoint: "https://s3.example.net", Bucket: "backups", AccessKeyRef: "file:/etc/secrets/key", SecretKeyRef: "file:/etc/secrets/secret"}, 200)
	post("repositories", model.Repository{ID: "repo-a", ServerID: "node-a", ProfileID: "s3", Prefix: "prod/node-a", PasswordRef: "file:/etc/secrets/password"}, 200)
	post("repositories", model.Repository{ID: "overlap", ServerID: "node-b", ProfileID: "s3", Prefix: "prod/node-a/sub", PasswordRef: "file:/etc/secrets/password"}, 400)
	plan := model.Plan{ID: "data", RepositoryID: "repo-a", Paths: []string{"/srv/data"}, Cron: "0 2 * * *", Timezone: "Europe/Moscow", KeepLast: 14, GraceMinutes: 60}
	post("plans", plan, 200)
	post("assignments", model.Assignment{ServerID: "node-b", PlanIDs: []string{"data"}}, 400)
	post("assignments", model.Assignment{ServerID: "node-a", PlanIDs: []string{"data"}}, 200)
	plan.Cron = "invalid"
	post("plans", plan, 400)
	s, _ := p.Store.Read(context.Background())
	if s.Servers["node-a"].DesiredRevision != 1 || s.Plans["data"].Cron != "0 2 * * *" {
		t.Fatal("invalid plan mutated desired state")
	}
	plan.Cron = "0 3 * * *"
	post("plans", plan, 200)
	s, _ = p.Store.Read(context.Background())
	if s.Servers["node-a"].DesiredRevision != 2 || s.Revisions["node-a"][0].Desired.Plans[0].Cron != "0 2 * * *" {
		t.Fatal("revision history mutated")
	}
	plan.KeepLast = 1
	post("plans", plan, 400)
	if w := request(t, h, "POST", "/api/v1/agent/report", credential, "node-a", model.Report{Revision: 2, Stage: "applied"}); w.Code != 400 {
		t.Fatal("unverified applied accepted")
	}
	if w := request(t, h, "POST", "/api/v1/agent/report", credential, "node-a", model.Report{Revision: 2, Stage: "blocked", Error: "unsupported"}); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	s, _ = p.Store.Read(context.Background())
	if s.Servers["node-a"].AppliedRevision != 0 || s.Servers["node-a"].ConfigStage != "blocked" {
		t.Fatal("false apply confirmation")
	}
}
func TestCSRFAndCookieTampering(t *testing.T) {
	_, h := setup(t)
	r := httptest.NewRequest("POST", "/api/v1/bootstrap", bytes.NewBufferString(`{"external_id":"node"}`))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("CSRF bypass")
	}
	a := Auth{Key: []byte(Token())}
	raw := a.seal(Identity{Subject: "alice"})
	var out Identity
	if a.open(raw, &out) != nil || out.Subject != "alice" {
		t.Fatal("signed session failed")
	}
	if a.open(raw+"x", &out) == nil {
		t.Fatal("tampered session accepted")
	}
}
