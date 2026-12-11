package backrest

import (
	"backrest-orchestra/internal/model"
	"context"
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
