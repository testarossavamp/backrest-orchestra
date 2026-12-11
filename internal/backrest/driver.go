// Package backrest isolates the version-specific wire format from the portal.
package backrest

import (
	"backrest-orchestra/internal/model"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

const SupportedReadVersion = "1.14.1"

// Read compatibility is independent of configuration-apply capability.
func supportsRead(version string) bool { return version == "1.14.1" || version == "1.15.1" }

var ErrApplyUnsupported = errors.New("configuration apply is not implemented for this Backrest version; configuration unchanged")

type Client struct {
	URL, Username, Password, Version string
	HTTP                             *http.Client
}

func Detect(ctx context.Context, binary string) (string, error) {
	b, e := exec.CommandContext(ctx, binary, "--version").Output()
	if e != nil {
		return "", e
	}
	v := regexp.MustCompile(`backrest version: v?([0-9]+\.[0-9]+\.[0-9]+)`).FindSubmatch(b)
	if len(v) != 2 {
		return "", errors.New("unrecognized Backrest version output")
	}
	return string(v[1]), nil
}
func New(raw, user, password, version string) (*Client, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return nil, errors.New("Backrest URL must be a loopback HTTP origin")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() {
		return nil, errors.New("Backrest API must use literal loopback IP")
	}
	return &Client{URL: strings.TrimRight(raw, "/"), Username: user, Password: password, Version: version, HTTP: &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func (c *Client) Apply(context.Context, model.Desired) error {
	if !supportsRead(c.Version) {
		return fmt.Errorf("unverified Backrest version %q; configuration unchanged", c.Version)
	}
	return ErrApplyUnsupported
}
func (c *Client) rpc(ctx context.Context, method string, body any, out any) error {
	b, e := json.Marshal(body)
	if e != nil {
		return e
	}
	r, e := http.NewRequestWithContext(ctx, "POST", c.URL+"/v1.Backrest/"+method, bytes.NewReader(b))
	if e != nil {
		return e
	}
	r.Header.Set("Content-Type", "application/json")
	if c.Username != "" {
		r.SetBasicAuth(c.Username, c.Password)
	}
	resp, e := c.HTTP.Do(r)
	if e != nil {
		return e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("Backrest %s: HTTP %d", method, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out)
}
func (c *Client) Operations(ctx context.Context) ([]model.Operation, error) {
	if !supportsRead(c.Version) {
		return nil, fmt.Errorf("unverified Backrest version %q", c.Version)
	}
	var wire struct {
		Operations []struct {
			ID     string `json:"id"`
			Plan   string `json:"planId"`
			Start  string `json:"unixTimeStartMs"`
			End    string `json:"unixTimeEndMs"`
			Status string `json:"status"`
			Backup *struct {
				DryRun bool `json:"dryRun"`
			} `json:"operationBackup"`
		} `json:"operations"`
	}
	if e := c.rpc(ctx, "GetOperations", map[string]any{"selector": map[string]any{}, "lastN": "1000"}, &wire); e != nil {
		return nil, e
	}
	out := []model.Operation{}
	for _, o := range wire.Operations {
		if o.Backup == nil || o.Backup.DryRun {
			continue
		}
		var start, end int64
		fmt.Sscan(o.Start, &start)
		fmt.Sscan(o.End, &end)
		status := map[string]string{"STATUS_SUCCESS": "success", "STATUS_WARNING": "warning", "STATUS_ERROR": "failed", "STATUS_PENDING": "pending", "STATUS_INPROGRESS": "running", "STATUS_SYSTEM_CANCELLED": "cancelled", "STATUS_USER_CANCELLED": "cancelled"}[o.Status]
		if status == "" {
			status = "unknown"
		}
		op := model.Operation{ID: o.ID, PlanID: o.Plan, Started: time.UnixMilli(start).UTC(), Status: status}
		if end > 0 {
			op.Finished = time.UnixMilli(end).UTC()
		}
		out = append(out, op)
	}
	return out, nil
}
