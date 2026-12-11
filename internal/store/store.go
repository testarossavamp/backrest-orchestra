package store

import (
	"backrest-orchestra/internal/model"
	"context"
	"encoding/json"
	"github.com/jackc/pgx/v5/pgxpool"
	"sync"
)

// Store serializes state transitions. PostgreSQL row locking also serializes replicas.
// This initial schema targets small fleets; history is bounded by the portal.
type Store struct {
	pool   *pgxpool.Pool
	mu     sync.Mutex
	memory model.State
}

func Memory() *Store { return &Store{memory: model.NewState()} }
func Open(ctx context.Context, dsn string) (*Store, error) {
	p, e := pgxpool.New(ctx, dsn)
	if e != nil {
		return nil, e
	}
	_, e = p.Exec(ctx, `CREATE TABLE IF NOT EXISTS orchestra_state (id integer PRIMARY KEY CHECK (id=1), body jsonb NOT NULL)`)
	if e != nil {
		p.Close()
		return nil, e
	}
	b, _ := json.Marshal(model.NewState())
	_, e = p.Exec(ctx, `INSERT INTO orchestra_state VALUES (1,$1) ON CONFLICT DO NOTHING`, b)
	if e != nil {
		p.Close()
		return nil, e
	}
	return &Store{pool: p}, nil
}
func (s *Store) Close() {
	if s.pool != nil {
		s.pool.Close()
	}
}
func (s *Store) Update(ctx context.Context, f func(*model.State) error) error {
	if s.pool == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		b, _ := json.Marshal(s.memory)
		var copy model.State
		if e := json.Unmarshal(b, &copy); e != nil {
			return e
		}
		if e := f(&copy); e != nil {
			return e
		}
		s.memory = copy
		return nil
	}
	tx, e := s.pool.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	var b []byte
	if e = tx.QueryRow(ctx, `SELECT body FROM orchestra_state WHERE id=1 FOR UPDATE`).Scan(&b); e != nil {
		return e
	}
	var state model.State
	if e = json.Unmarshal(b, &state); e != nil {
		return e
	}
	if e = f(&state); e != nil {
		return e
	}
	b, e = json.Marshal(state)
	if e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `UPDATE orchestra_state SET body=$1 WHERE id=1`, b); e != nil {
		return e
	}
	return tx.Commit(ctx)
}
func (s *Store) Read(ctx context.Context) (model.State, error) {
	var out model.State
	if s.pool == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		b, e := json.Marshal(s.memory)
		if e != nil {
			return out, e
		}
		e = json.Unmarshal(b, &out)
		return out, e
	}
	var b []byte
	e := s.pool.QueryRow(ctx, `SELECT body FROM orchestra_state WHERE id=1`).Scan(&b)
	if e != nil {
		return out, e
	}
	e = json.Unmarshal(b, &out)
	return out, e
}
