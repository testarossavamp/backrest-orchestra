package portal

import (
	"backrest-orchestra/internal/model"
	"backrest-orchestra/internal/store"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
)

//go:embed web/*
var web embed.FS

type Portal struct {
	Store   *store.Store
	Auth    *Auth
	Secrets *SecretBox
}

func Token() string {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b)
}
func Hash(s string) string   { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
func equal(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
func jsonOut(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, status int, e error) {
	jsonOut(w, status, map[string]string{"error": e.Error()})
}
func decode(w http.ResponseWriter, r *http.Request, v any) error {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20))
	if e := d.Decode(v); e != nil {
		return e
	}
	var extra any
	if e := d.Decode(&extra); e == nil {
		return errors.New("multiple JSON values")
	} else if !errors.Is(e, io.EOF) {
		return e
	}
	return nil
}
func audit(s *model.State, actor, action, target string) {
	s.Audit = append(s.Audit, model.Audit{At: time.Now().UTC(), Actor: actor, Action: action, Target: target})
	if len(s.Audit) > 10000 {
		s.Audit = s.Audit[len(s.Audit)-10000:]
	}
}
func (p *Portal) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) })
	m.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if _, e := p.Store.Read(r.Context()); e != nil {
			http.Error(w, "database unavailable", 503)
			return
		}
		w.Write([]byte("ok\n"))
	})
	m.HandleFunc("POST /api/v1/agent/register", p.register)
	for _, route := range []string{"heartbeat", "desired", "report", "operations", "secrets"} {
		m.HandleFunc("/api/v1/agent/"+route, p.machine)
	}
	m.HandleFunc("/api/v1/", p.user)
	p.Auth.Routes(m)
	f, _ := fs.Sub(web, "web")
	m.Handle("/", http.FileServer(http.FS(f)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		w.Header().Set("Cache-Control", "no-store")
		m.ServeHTTP(w, r)
	})
}
func (p *Portal) register(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ExternalID string `json:"external_id"`
		Name       string `json:"name"`
		Credential string `json:"credential"`
	}
	if e := decode(w, r, &in); e != nil || !model.ValidID(in.ExternalID) || len(in.Name) > 200 || len(in.Credential) != 64 {
		fail(w, 400, errors.New("external_id, name and 64-character agent-generated credential required"))
		return
	}
	bootstrap := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	var result model.Server
	e := p.Store.Update(r.Context(), func(s *model.State) error {
		hash := Hash(bootstrap)
		b, ok := s.Bootstrap[hash]
		if !ok || time.Now().After(b.Expires) || b.ExternalID != in.ExternalID {
			return errors.New("invalid or expired scoped bootstrap token")
		}
		var existing *model.StoredServer
		for _, v := range s.Servers {
			if v.ExternalID == in.ExternalID {
				copy := v
				existing = &copy
				break
			}
		}
		if b.Used {
			if existing != nil && !existing.Revoked && equal(existing.TokenHash, Hash(in.Credential)) {
				result = existing.Server
				return nil
			}
			return errors.New("bootstrap token already consumed")
		}
		v := model.StoredServer{Server: model.Server{ID: in.ExternalID, ExternalID: in.ExternalID, Name: in.Name, ConfigStage: "unconfigured", Tags: []string{}}}
		if existing != nil {
			v = *existing
			if v.TokenHash != "" {
				return errors.New("server already enrolled; revoke before re-enrollment")
			}
		}
		v.TokenHash = Hash(in.Credential)
		v.Revoked = false
		s.Servers[v.ID] = v
		b.Used = true
		s.Bootstrap[hash] = b
		result = v.Server
		audit(s, "bootstrap:"+in.ExternalID, "enroll", v.ID)
		return nil
	})
	if e != nil {
		fail(w, 401, e)
		return
	}
	jsonOut(w, 200, result)
}
func (p *Portal) machine(w http.ResponseWriter, r *http.Request) {
	id := r.Header.Get("X-Server-ID")
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	state, e := p.Store.Read(r.Context())
	if e != nil {
		fail(w, 503, errors.New("database unavailable"))
		return
	}
	v, ok := state.Servers[id]
	if !ok || v.Revoked || v.TokenHash == "" || !equal(v.TokenHash, Hash(token)) {
		fail(w, 401, errors.New("invalid machine credential"))
		return
	}
	route := strings.TrimPrefix(r.URL.Path, "/api/v1/agent/")
	if route == "secrets" && r.Method == "GET" {
		values, err := p.machineSecrets(&state, id)
		if err != nil {
			fail(w, 503, err)
			return
		}
		jsonOut(w, 200, values)
		return
	}
	if route == "desired" && r.Method == "GET" {
		revs := state.Revisions[id]
		if len(revs) == 0 {
			jsonOut(w, 200, model.Desired{})
			return
		}
		jsonOut(w, 200, revs[len(revs)-1].Desired)
		return
	}
	if r.Method != "POST" {
		fail(w, 405, errors.New("method not allowed"))
		return
	}
	var apply func(*model.State) error
	switch route {
	case "heartbeat":
		var in struct {
			AgentVersion    string `json:"agent_version"`
			BackrestVersion string `json:"backrest_version"`
			Reachable       bool   `json:"backrest_reachable"`
			Error           string `json:"collection_error"`
		}
		if e = decode(w, r, &in); e != nil {
			fail(w, 400, e)
			return
		}
		if len(in.Error) > 2000 || len(in.AgentVersion) > 100 || len(in.BackrestVersion) > 100 {
			fail(w, 400, errors.New("heartbeat fields too long"))
			return
		}
		apply = func(s *model.State) error {
			x := s.Servers[id]
			x.LastSeen = time.Now().UTC()
			x.AgentVersion = in.AgentVersion
			x.BackrestVersion = in.BackrestVersion
			x.BackrestReachable = in.Reachable
			x.CollectionError = in.Error
			s.Servers[id] = x
			return nil
		}
	case "report":
		var in model.Report
		if e = decode(w, r, &in); e != nil {
			fail(w, 400, e)
			return
		}
		if in.Stage != "blocked" && in.Stage != "rendered" && in.Stage != "validation_failed" {
			fail(w, 400, errors.New("unsupported report stage; no verified apply driver installed"))
			return
		}
		if len(in.Error) > 2000 {
			fail(w, 400, errors.New("report too long"))
			return
		}
		apply = func(s *model.State) error {
			revs := s.Revisions[id]
			index := -1
			for i := range revs {
				if revs[i].Desired.Revision == in.Revision {
					index = i
					break
				}
			}
			if index < 0 {
				return errors.New("unknown revision")
			}
			in.At = time.Now().UTC()
			reports := revs[index].Reports
			if len(reports) == 0 || reports[len(reports)-1].Stage != in.Stage || reports[len(reports)-1].Error != in.Error {
				reports = append(reports, in)
				if len(reports) > 100 {
					reports = reports[len(reports)-100:]
				}
				revs[index].Reports = reports
			}
			s.Revisions[id] = revs
			x := s.Servers[id]
			if in.Revision == x.DesiredRevision {
				x.ConfigStage = in.Stage
				x.ConfigError = in.Error
				if in.Stage == "rendered" {
					x.RenderedRevision = in.Revision
				}
				s.Servers[id] = x
			}
			return nil
		}
	case "operations":
		var in []model.Operation
		if e = decode(w, r, &in); e != nil {
			fail(w, 400, e)
			return
		}
		if len(in) > 1000 {
			fail(w, 400, errors.New("operation batch exceeds 1000"))
			return
		}
		apply = func(s *model.State) error {
			for _, op := range in {
				if !model.ValidID(op.ID) || !model.ValidID(op.PlanID) || op.Started.IsZero() || op.Started.After(time.Now().Add(5*time.Minute)) || (!op.Finished.IsZero() && op.Finished.Before(op.Started)) {
					return errors.New("invalid operation identity or timestamps")
				}
				switch op.Status {
				case "success", "warning", "failed", "running", "pending", "cancelled", "unknown":
					if (op.Status == "success" || op.Status == "warning" || op.Status == "failed" || op.Status == "cancelled") && (op.Finished.IsZero() || op.Finished.After(time.Now().Add(5*time.Minute))) {
						return errors.New("terminal operation requires valid finish time")
					}
				default:
					return errors.New("invalid operation status")
				}
				op.ServerID = id
				key := id + ":" + op.ID
				if old, ok := s.Operations[key]; ok && !old.Finished.IsZero() && op.Finished.IsZero() {
					continue
				}
				s.Operations[key] = op
			}
			return nil
		}
	default:
		fail(w, 404, errors.New("unknown agent endpoint"))
		return
	}
	e = p.Store.Update(r.Context(), func(s *model.State) error {
		x, ok := s.Servers[id]
		if !ok || x.Revoked || !equal(x.TokenHash, Hash(token)) {
			return errors.New("credential revoked")
		}
		return apply(s)
	})
	if e != nil {
		fail(w, 400, e)
		return
	}
	jsonOut(w, 200, map[string]bool{"ok": true})
}
func desired(s *model.State, id string) (model.Desired, error) {
	d := model.Desired{Revision: s.Servers[id].DesiredRevision + 1, Plans: []model.Plan{}, Repositories: []model.Repository{}, Profiles: []model.S3Profile{}}
	repos := map[string]bool{}
	profiles := map[string]bool{}
	for _, pid := range s.Assignments[id].PlanIDs {
		p, ok := s.Plans[pid]
		if !ok {
			return d, errors.New("unknown plan")
		}
		repo, ok := s.Repositories[p.RepositoryID]
		if !ok || repo.ServerID != id {
			return d, errors.New("repository must belong to assigned server")
		}
		profile, ok := s.Profiles[repo.ProfileID]
		if !ok {
			return d, errors.New("unknown S3 profile")
		}
		d.Plans = append(d.Plans, p)
		if !repos[repo.ID] {
			d.Repositories = append(d.Repositories, repo)
			repos[repo.ID] = true
		}
		if !profiles[profile.ID] {
			d.Profiles = append(d.Profiles, profile)
			profiles[profile.ID] = true
		}
	}
	return d, nil
}
func publish(s *model.State, id, actor string) error {
	d, e := desired(s, id)
	if e != nil {
		return e
	}
	v := s.Servers[id]
	v.DesiredRevision = d.Revision
	v.ConfigStage = "pending"
	v.ConfigError = ""
	s.Servers[id] = v
	s.Revisions[id] = append(s.Revisions[id], model.Revision{ServerID: id, Desired: d, Created: time.Now().UTC(), Actor: actor, Reports: []model.Report{}})
	if len(s.Revisions[id]) > 100 {
		s.Revisions[id] = s.Revisions[id][len(s.Revisions[id])-100:]
	}
	return nil
}
func (p *Portal) user(w http.ResponseWriter, r *http.Request) {
	identity, e := p.Auth.Identity(r)
	if e != nil {
		fail(w, 401, e)
		return
	}
	if r.Method == "GET" {
		s, e := p.Store.Read(r.Context())
		if e != nil {
			fail(w, 503, errors.New("database unavailable"))
			return
		}
		if r.URL.Path != "/api/v1/state" {
			fail(w, 404, errors.New("unknown endpoint"))
			return
		}
		servers := map[string]model.Server{}
		online := map[string]bool{}
		for id, v := range s.Servers {
			servers[id] = v.Server
			online[id] = !v.Revoked && !v.LastSeen.IsZero() && time.Since(v.LastSeen) < 3*time.Minute
		}
		fresh := map[string]string{}
		lastSuccess := map[string]time.Time{}
		latest := map[string]model.Operation{}
		for _, op := range s.Operations {
			k := op.ServerID + ":" + op.PlanID
			if op.Status == "success" && op.Finished.After(lastSuccess[k]) {
				lastSuccess[k] = op.Finished
			}
			if op.Started.After(latest[k].Started) {
				latest[k] = op
			}
		}
		for sid, a := range s.Assignments {
			for _, pid := range a.PlanIDs {
				k := sid + ":" + pid
				fresh[k] = model.Freshness(s.Plans[pid], lastSuccess[k], time.Now())
			}
		}
		jsonOut(w, 200, map[string]any{"identity": identity, "servers": servers, "online": online, "profiles": s.Profiles, "repositories": s.Repositories, "plans": s.Plans, "assignments": s.Assignments, "revisions": s.Revisions, "operations": s.Operations, "freshness": fresh, "last_success": lastSuccess, "latest_operations": latest, "audit": s.Audit})
		return
	}
	if !identity.Editor {
		fail(w, 403, errors.New("editor role required"))
		return
	}
	if r.Method != "POST" {
		fail(w, 405, errors.New("method not allowed"))
		return
	}
	if !p.Auth.ValidCSRF(r) {
		fail(w, 403, errors.New("invalid CSRF token or origin"))
		return
	}
	var result any = map[string]bool{"ok": true}
	route := strings.TrimPrefix(r.URL.Path, "/api/v1/")
	var transition func(*model.State) error
	target := ""
	switch route {
	case "servers":
		var in model.Server
		if e = decode(w, r, &in); e != nil {
			fail(w, 400, e)
			return
		}
		if !model.ValidID(in.ID) || !model.ValidID(in.ExternalID) || in.ID != in.ExternalID || len(in.Name) > 200 || len(in.Environment) > 100 || len(in.Tags) > 50 {
			fail(w, 400, errors.New("valid matching id/external_id and bounded metadata required"))
			return
		}
		if in.UIURL != "" {
			u, e := url.Parse(in.UIURL)
			if e != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
				fail(w, 400, errors.New("invalid UI URL"))
				return
			}
		}
		target = in.ID
		transition = func(s *model.State) error {
			old, ok := s.Servers[in.ID]
			if !ok {
				old = model.StoredServer{Server: model.Server{ID: in.ID, ExternalID: in.ExternalID, ConfigStage: "unconfigured"}}
			}
			old.Name = in.Name
			old.Environment = in.Environment
			old.Tags = in.Tags
			old.UIURL = in.UIURL
			s.Servers[in.ID] = old
			return nil
		}
	case "bootstrap":
		var in struct {
			ExternalID string `json:"external_id"`
		}
		if e = decode(w, r, &in); e != nil || !model.ValidID(in.ExternalID) {
			fail(w, 400, errors.New("valid external_id required"))
			return
		}
		target = in.ExternalID
		raw := Token()
		expires := time.Now().UTC().Add(15 * time.Minute)
		result = map[string]any{"token": raw, "expires": expires, "external_id": in.ExternalID}
		transition = func(s *model.State) error {
			for k, b := range s.Bootstrap {
				if b.ExternalID == in.ExternalID || time.Now().After(b.Expires) {
					delete(s.Bootstrap, k)
				}
			}
			s.Bootstrap[Hash(raw)] = model.Bootstrap{Hash: Hash(raw), ExternalID: in.ExternalID, Expires: expires}
			return nil
		}
	case "revoke":
		var in struct {
			ID string `json:"id"`
		}
		if e = decode(w, r, &in); e != nil {
			fail(w, 400, e)
			return
		}
		target = in.ID
		transition = func(s *model.State) error {
			v, ok := s.Servers[in.ID]
			if !ok {
				return errors.New("unknown server")
			}
			v.Revoked = true
			v.TokenHash = ""
			s.Servers[in.ID] = v
			return nil
		}
	case "profiles":
		var in struct {
			model.S3Profile
			AccessKey string `json:"access_key"`
			SecretKey string `json:"secret_key"`
		}
		if e = decode(w, r, &in); e == nil {
			copy := in.S3Profile
			if in.AccessKey != "" {
				copy.AccessKeyRef = "file:/input"
			}
			if in.SecretKey != "" {
				copy.SecretKeyRef = "file:/input"
			}
			e = copy.Validate()
		}
		if e != nil {
			fail(w, 400, e)
			return
		}
		target = in.ID
		transition = func(s *model.State) error {
			if _, ok := s.Profiles[in.ID]; ok {
				return errors.New("profiles are immutable; create a new ID for URI/credential changes")
			}
			profile := in.S3Profile
			var err error
			profile.AccessKeyRef, err = p.credential(s, in.AccessKey, in.AccessKeyRef)
			if err != nil {
				return err
			}
			profile.SecretKeyRef, err = p.credential(s, in.SecretKey, in.SecretKeyRef)
			if err != nil {
				return err
			}
			s.Profiles[in.ID] = profile
			return nil
		}
	case "repositories":
		var in struct {
			model.Repository
			Password string `json:"password"`
		}
		if e = decode(w, r, &in); e == nil {
			copy := in.Repository
			if in.Password != "" {
				copy.PasswordRef = "file:/input"
			}
			e = copy.Validate()
		}
		if e != nil {
			fail(w, 400, e)
			return
		}
		target = in.ID
		transition = func(s *model.State) error {
			if _, ok := s.Repositories[in.ID]; ok {
				return errors.New("repositories are immutable; create a new ID for URI changes")
			}
			profile, ok := s.Profiles[in.ProfileID]
			if !ok {
				return errors.New("unknown profile")
			}
			if _, ok = s.Servers[in.ServerID]; !ok {
				return errors.New("unknown server")
			}
			for _, v := range s.Repositories {
				other := s.Profiles[v.ProfileID]
				if other.Endpoint == profile.Endpoint && other.Bucket == profile.Bucket && (in.Prefix == v.Prefix || strings.HasPrefix(in.Prefix, v.Prefix+"/") || strings.HasPrefix(v.Prefix, in.Prefix+"/")) {
					return errors.New("repository prefixes must not overlap")
				}
			}
			repo := in.Repository
			var err error
			repo.PasswordRef, err = p.credential(s, in.Password, in.PasswordRef)
			if err != nil {
				return err
			}
			s.Repositories[in.ID] = repo
			return nil
		}
	case "plans":
		var in struct {
			model.Plan
			ConfirmRetention bool `json:"confirm_retention"`
		}
		if e = decode(w, r, &in); e == nil {
			e = in.Plan.Validate()
		}
		if e != nil {
			fail(w, 400, e)
			return
		}
		target = in.ID
		transition = func(s *model.State) error {
			if _, ok := s.Repositories[in.RepositoryID]; !ok {
				return errors.New("unknown repository")
			}
			if old, ok := s.Plans[in.ID]; ok {
				if old.RepositoryID != in.RepositoryID {
					return errors.New("repository changes require a new plan ID")
				}
				if in.KeepLast < old.KeepLast && !in.ConfirmRetention {
					return errors.New("retention reduction requires confirm_retention=true")
				}
			}
			s.Plans[in.ID] = in.Plan
			for sid, a := range s.Assignments {
				for _, pid := range a.PlanIDs {
					if pid == in.ID {
						if e := publish(s, sid, identity.Subject); e != nil {
							return e
						}
						break
					}
				}
			}
			return nil
		}
	case "assignments":
		var in model.Assignment
		if e = decode(w, r, &in); e != nil {
			fail(w, 400, e)
			return
		}
		target = in.ServerID
		if in.PlanIDs == nil {
			in.PlanIDs = []string{}
		}
		transition = func(s *model.State) error {
			if _, ok := s.Servers[in.ServerID]; !ok {
				return errors.New("unknown server")
			}
			seen := map[string]bool{}
			for _, id := range in.PlanIDs {
				if seen[id] {
					return errors.New("duplicate plan")
				}
				seen[id] = true
			}
			s.Assignments[in.ServerID] = in
			return publish(s, in.ServerID, identity.Subject)
		}
	default:
		fail(w, 404, errors.New("unknown endpoint"))
		return
	}
	e = p.Store.Update(r.Context(), func(s *model.State) error {
		if e := transition(s); e != nil {
			return e
		}
		audit(s, identity.Subject, route, target)
		return nil
	})
	if e != nil {
		slog.Debug("state transition rejected", "route", route, "error", e)
		fail(w, 400, e)
		return
	}
	jsonOut(w, 200, result)
}

// Sweep bounds operation history. Audit and revisions have independent limits.
func (p *Portal) Sweep(ctx context.Context) error {
	return p.Store.Update(ctx, func(s *model.State) error {
		cut := time.Now().Add(-90 * 24 * time.Hour)
		for k, op := range s.Operations {
			if op.Started.Before(cut) {
				delete(s.Operations, k)
			}
		}
		for k, b := range s.Bootstrap {
			if time.Now().After(b.Expires) {
				delete(s.Bootstrap, k)
			}
		}
		return nil
	})
}
