package agent

import (
	"backrest-orchestra/internal/model"
	"backrest-orchestra/internal/portal"
	"backrest-orchestra/internal/store"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAgentEnrollReportAndPortalOutage(t *testing.T) {
	ctx := context.Background()
	db := store.Memory()
	bootstrap := "scoped-test-bootstrap"
	db.Update(ctx, func(s *model.State) error {
		s.Bootstrap[portal.Hash(bootstrap)] = model.Bootstrap{Hash: portal.Hash(bootstrap), ExternalID: "vm-1", Expires: time.Now().Add(time.Hour)}
		return nil
	})
	auth, e := portal.NewAuth(ctx, true, "http://127.0.0.1:8080", "", "", "", "", "", "")
	if e != nil {
		t.Fatal(e)
	}
	p := &portal.Portal{Store: db, Auth: auth}
	server := httptest.NewServer(p.Handler())
	defer server.Close()
	backrestAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"operations":[]}`))
	}))
	defer backrestAPI.Close()
	dir := t.TempDir()
	binary := filepath.Join(dir, "backrest")
	os.WriteFile(binary, []byte("#!/bin/sh\necho 'backrest version: 1.15.1, commit: test'\n"), 0700)
	tokenFile := filepath.Join(dir, "bootstrap")
	os.WriteFile(tokenFile, []byte(bootstrap), 0600)
	existing := filepath.Join(dir, "backrest-config.json")
	os.WriteFile(existing, []byte("last-known-good"), 0600)
	c := Config{PortalURL: server.URL, ExternalID: "vm-1", Name: "vm", StateDir: filepath.Join(dir, "state"), BootstrapFile: tokenFile, BackrestBinary: binary, BackrestURL: backrestAPI.URL, PollSeconds: 5, Dev: true}
	a, e := New(c)
	if e != nil {
		t.Fatal(e)
	}
	if e = a.Step(ctx); e != nil {
		t.Fatal(e)
	}
	db.Update(ctx, func(s *model.State) error {
		v := s.Servers["vm-1"]
		v.DesiredRevision = 1
		s.Servers["vm-1"] = v
		s.Revisions["vm-1"] = []model.Revision{{ServerID: "vm-1", Desired: model.Desired{Revision: 1}}}
		return nil
	})
	if e = a.Step(ctx); e != nil {
		t.Fatal(e)
	}
	state, _ := db.Read(ctx)
	vm := state.Servers["vm-1"]
	if vm.LastSeen.IsZero() || !vm.BackrestReachable || vm.ConfigStage != "blocked" || vm.AppliedRevision != 0 {
		t.Fatalf("unexpected state: %+v", vm)
	}
	restarted, e := New(c)
	if e != nil || !restarted.state.Enrolled || restarted.state.Credential != a.state.Credential {
		t.Fatalf("identity not persisted: %v", e)
	}
	info, _ := os.Stat(filepath.Join(c.StateDir, "identity.json"))
	if info.Mode().Perm() != 0600 {
		t.Fatal("identity permissions")
	}
	b, _ := os.ReadFile(filepath.Join(c.StateDir, "identity.json"))
	var persisted localState
	if json.Unmarshal(b, &persisted) != nil || persisted.Credential == "" {
		t.Fatal("invalid state")
	}
	server.Close()
	if e = a.Step(ctx); e == nil {
		t.Fatal("outage not reported")
	}
	b, _ = os.ReadFile(existing)
	if string(b) != "last-known-good" {
		t.Fatal("outage changed Backrest config")
	}
	c.ExternalID = "clone"
	if _, e = New(c); e == nil {
		t.Fatal("cloned identity accepted")
	}
}
