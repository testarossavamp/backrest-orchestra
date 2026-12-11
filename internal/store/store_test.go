package store

import (
	"backrest-orchestra/internal/model"
	"context"
	"errors"
	"os"
	"testing"
)

func TestTransactionRollback(t *testing.T) {
	s := Memory()
	ctx := context.Background()
	e := s.Update(ctx, func(state *model.State) error {
		state.Plans["bad"] = model.Plan{ID: "bad"}
		return errors.New("rollback")
	})
	if e == nil {
		t.Fatal("expected rejection")
	}
	state, _ := s.Read(ctx)
	if len(state.Plans) != 0 {
		t.Fatal("failed transaction persisted")
	}
}
func TestPostgresPersistence(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set TEST_DATABASE_URL to exercise PostgreSQL")
	}
	ctx := context.Background()
	s, e := Open(ctx, dsn)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	id := "integration-check"
	if e = s.Update(ctx, func(state *model.State) error { state.Plans[id] = model.Plan{ID: id}; return nil }); e != nil {
		t.Fatal(e)
	}
	other, e := Open(ctx, dsn)
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	state, e := other.Read(ctx)
	if e != nil || state.Plans[id].ID != id {
		t.Fatalf("persistence: %v", e)
	}
	s.Update(ctx, func(state *model.State) error { delete(state.Plans, id); return nil })
}
