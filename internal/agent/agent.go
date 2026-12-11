package agent

import (
	"backrest-orchestra/internal/backrest"
	"backrest-orchestra/internal/model"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const Version = "0.1.0"

type Config struct {
	PortalURL            string `json:"portal_url"`
	ExternalID           string `json:"external_id"`
	Name                 string `json:"name"`
	StateDir             string `json:"state_dir"`
	BootstrapFile        string `json:"bootstrap_file"`
	CAFile               string `json:"ca_file"`
	BackrestBinary       string `json:"backrest_binary"`
	BackrestURL          string `json:"backrest_url"`
	BackrestUsername     string `json:"backrest_username"`
	BackrestPasswordFile string `json:"backrest_password_file"`
	PollSeconds          int    `json:"poll_seconds"`
	Dev                  bool   `json:"dev"`
}
type localState struct {
	Credential string `json:"credential"`
	Enrolled   bool   `json:"enrolled"`
	ExternalID string `json:"external_id"`
	PortalURL  string `json:"portal_url"`
}
type Agent struct {
	config Config
	http   *http.Client
	state  localState
}

func New(c Config) (*Agent, error) {
	u, e := url.Parse(c.PortalURL)
	if e != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return nil, errors.New("invalid portal origin")
	}
	if u.Scheme != "https" && !(c.Dev && u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost")) {
		return nil, errors.New("portal requires HTTPS")
	}
	c.PortalURL = strings.TrimRight(c.PortalURL, "/")
	if !model.ValidID(c.ExternalID) || !filepath.IsAbs(c.StateDir) || !filepath.IsAbs(c.BackrestBinary) {
		return nil, errors.New("external_id and absolute state_dir/backrest_binary required")
	}
	if c.PollSeconds < 5 || c.PollSeconds > 3600 {
		return nil, errors.New("poll_seconds must be 5..3600")
	}
	roots, e := x509.SystemCertPool()
	if e != nil {
		roots = x509.NewCertPool()
	}
	if c.CAFile != "" {
		b, e := os.ReadFile(c.CAFile)
		if e != nil {
			return nil, e
		}
		if !roots.AppendCertsFromPEM(b) {
			return nil, errors.New("invalid CA file")
		}
	}
	a := &Agent{config: c, http: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if e = os.MkdirAll(c.StateDir, 0700); e != nil {
		return nil, e
	}
	if e = os.Chmod(c.StateDir, 0700); e != nil {
		return nil, e
	}
	b, e := os.ReadFile(filepath.Join(c.StateDir, "identity.json"))
	if e == nil {
		if e = json.Unmarshal(b, &a.state); e != nil {
			return nil, e
		}
		if a.state.ExternalID != c.ExternalID || a.state.PortalURL != c.PortalURL || len(a.state.Credential) != 64 {
			return nil, errors.New("identity does not match portal/external_id; cloned VMs need new state")
		}
	} else if os.IsNotExist(e) {
		raw := make([]byte, 32)
		if _, e = rand.Read(raw); e != nil {
			return nil, e
		}
		a.state = localState{Credential: hex.EncodeToString(raw), ExternalID: c.ExternalID, PortalURL: c.PortalURL}
		if e = a.save(); e != nil {
			return nil, e
		}
	} else {
		return nil, e
	}
	return a, nil
}
func (a *Agent) save() error {
	b, e := json.Marshal(a.state)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(a.config.StateDir, ".identity-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(b)
	}
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), filepath.Join(a.config.StateDir, "identity.json"))
}
func (a *Agent) call(ctx context.Context, method, route, credential string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, e := json.Marshal(in)
		if e != nil {
			return e
		}
		body = bytes.NewReader(b)
	}
	r, e := http.NewRequestWithContext(ctx, method, a.config.PortalURL+"/api/v1/agent/"+route, body)
	if e != nil {
		return e
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+credential)
	r.Header.Set("X-Server-ID", a.config.ExternalID)
	resp, e := a.http.Do(r)
	if e != nil {
		return e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("portal %s: HTTP %d", route, resp.StatusCode)
	}
	if out != nil {
		return json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out)
	}
	return nil
}
func (a *Agent) Step(ctx context.Context) error {
	if !a.state.Enrolled {
		bootstrap, e := os.ReadFile(a.config.BootstrapFile)
		if e != nil {
			return e
		}
		in := map[string]string{"external_id": a.config.ExternalID, "name": a.config.Name, "credential": a.state.Credential}
		if e = a.call(ctx, "POST", "register", strings.TrimSpace(string(bootstrap)), in, nil); e != nil {
			return e
		}
		a.state.Enrolled = true
		if e = a.save(); e != nil {
			return e
		}
	}
	version, detectErr := backrest.Detect(ctx, a.config.BackrestBinary)
	var password string
	if a.config.BackrestPasswordFile != "" {
		b, e := os.ReadFile(a.config.BackrestPasswordFile)
		if e != nil {
			return e
		}
		password = strings.TrimRight(string(b), "\r\n")
	}
	client, e := backrest.New(a.config.BackrestURL, a.config.BackrestUsername, password, version)
	if e != nil {
		return e
	}
	var ops []model.Operation
	collectionErr := detectErr
	if collectionErr == nil {
		ops, collectionErr = client.Operations(ctx)
	}
	message := ""
	if collectionErr != nil {
		message = collectionErr.Error()
	}
	heartbeat := map[string]any{"agent_version": Version, "backrest_version": version, "backrest_reachable": collectionErr == nil, "collection_error": message}
	if e = a.call(ctx, "POST", "heartbeat", a.state.Credential, heartbeat, nil); e != nil {
		return e
	}
	if collectionErr == nil {
		if e = a.call(ctx, "POST", "operations", a.state.Credential, ops, nil); e != nil {
			return e
		}
	}
	var desired model.Desired
	if e = a.call(ctx, "GET", "desired", a.state.Credential, nil, &desired); e != nil {
		return e
	}
	if desired.Revision > 0 {
		e = client.Apply(ctx, desired)
		if e == nil {
			return errors.New("driver unexpectedly claimed apply support")
		}
		report := model.Report{Revision: desired.Revision, Stage: "blocked", Error: e.Error()}
		if e = a.call(ctx, "POST", "report", a.state.Credential, report, nil); e != nil {
			return e
		}
	}
	return nil
}
func (a *Agent) Run(ctx context.Context) {
	failures := 0
	for {
		stepCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
		e := a.Step(stepCtx)
		cancel()
		if e != nil {
			slog.Warn("agent poll failed", "error", e)
			if failures < 6 {
				failures++
			}
		} else {
			failures = 0
		}
		delay := time.Duration(a.config.PollSeconds) * time.Second * time.Duration(1<<failures)
		if delay > 10*time.Minute {
			delay = 10 * time.Minute
		}
		jitter, _ := rand.Int(rand.Reader, big.NewInt(int64(delay/5)+1))
		delay += time.Duration(jitter.Int64())
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
