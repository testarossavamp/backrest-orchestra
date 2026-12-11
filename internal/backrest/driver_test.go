package backrest

import (
	"backrest-orchestra/internal/model"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOperationsAndDryRun(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1.Backrest/GetOperations" {
			t.Error(r.URL.Path)
		}
		var request struct {
			Selector map[string]any `json:"selector"`
			LastN    string         `json:"lastN"`
		}
		if e := json.NewDecoder(r.Body).Decode(&request); e != nil || request.Selector == nil || request.LastN != "1000" {
			http.Error(w, `{"code":"unknown","message":"empty selector"}`, 500)
			t.Error("missing selector or limit")
			return
		}
		fmt.Fprint(w, `{"operations":[{"id":"123","planId":"data","unixTimeStartMs":"1700000000000","unixTimeEndMs":"1700000001000","status":"STATUS_SUCCESS","operationBackup":{}},{"id":"124","planId":"data","status":"STATUS_SUCCESS","operationBackup":{"dryRun":true}},{"id":"125","operationPrune":{}}]}`)
	}))
	defer s.Close()
	c, e := New(s.URL, "", "", SupportedReadVersion)
	if e != nil {
		t.Fatal(e)
	}
	ops, e := c.Operations(context.Background())
	if e != nil || len(ops) != 1 || ops[0].Status != "success" || ops[0].Finished.IsZero() {
		t.Fatalf("%+v %v", ops, e)
	}
}
func TestApplyFailsClosed(t *testing.T) {
	c := Client{Version: SupportedReadVersion}
	if !errors.Is(c.Apply(context.Background(), model.Desired{Revision: 1}), ErrApplyUnsupported) {
		t.Fatal("apply not blocked")
	}
	c.Version = "9.9.9"
	if c.Apply(context.Background(), model.Desired{}) == nil {
		t.Fatal("unknown release accepted")
	}
}
func TestLocalBoundary(t *testing.T) {
	for _, v := range []string{"http://example.com:9898", "http://localhost:9898", "https://127.0.0.1", "http://127.0.0.1:9898/path", "http://user:pass@127.0.0.1:9898"} {
		if _, e := New(v, "", "", SupportedReadVersion); e == nil {
			t.Errorf("accepted %q", v)
		}
	}
}

func TestReadCompatibilityAndStatuses(t *testing.T) {
	for _, version := range []string{"1.14.1", "1.15.1"} {
		t.Run(version, func(t *testing.T) {
			responses := []string{`{}`, `{"operations":[{"id":"1","planId":"data","unixTimeStartMs":"1700000000000","status":"STATUS_INPROGRESS","operationBackup":{}},{"id":"2","planId":"data","unixTimeStartMs":"1700000000000","unixTimeEndMs":"1700000001000","status":"STATUS_ERROR","operationBackup":{"snapshotForgot":false}},{"id":"3","planId":"data","unixTimeStartMs":"1700000000000","unixTimeEndMs":"1700000001000","status":"STATUS_SUCCESS","operationBackup":{"snapshotForgot":true}}]}`}
			for i, response := range responses {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					u, p, ok := r.BasicAuth()
					if !ok || u != "admin" || p != "test-password" {
						t.Error("Basic Auth missing")
					}
					fmt.Fprint(w, response)
				}))
				c, e := New(server.URL, "admin", "test-password", version)
				if e != nil {
					t.Fatal(e)
				}
				ops, e := c.Operations(context.Background())
				server.Close()
				if e != nil {
					t.Fatal(e)
				}
				if i == 0 && len(ops) != 0 {
					t.Fatal("empty history not accepted")
				}
				if i == 1 && (len(ops) != 3 || ops[0].Status != "running" || ops[1].Status != "failed" || ops[2].Status != "success") {
					t.Fatalf("bad status mapping: %+v", ops)
				}
				if !errors.Is(c.Apply(context.Background(), model.Desired{}), ErrApplyUnsupported) {
					t.Fatal("read support enabled apply")
				}
			}
		})
	}
	c := Client{Version: "1.15.2"}
	if _, e := c.Operations(context.Background()); e == nil {
		t.Fatal("unverified version accepted")
	}
}
