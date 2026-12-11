package model

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/robfig/cron/v3"
)

func ValidID(s string) bool {
	if len(s) < 1 || len(s) > 100 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return s != "." && s != ".."
}
func ValidateRef(s string) bool {
	return strings.HasPrefix(s, "file:/") && path.Clean(strings.TrimPrefix(s, "file:")) == strings.TrimPrefix(s, "file:") && !strings.ContainsAny(s, "\r\n${}")
}
func (p Plan) Validate() error {
	if !ValidID(p.ID) || !ValidID(p.RepositoryID) {
		return errors.New("invalid plan/repository ID")
	}
	if len(p.Paths) == 0 || p.KeepLast < 1 || p.KeepLast > 100000 || p.GraceMinutes < 0 || p.GraceMinutes > 10080 {
		return errors.New("paths, positive keep_last and bounded grace_minutes required")
	}
	for _, v := range p.Paths {
		if !strings.HasPrefix(v, "/") || strings.ContainsRune(v, 0) {
			return errors.New("backup paths must be absolute")
		}
	}
	if _, e := time.LoadLocation(p.Timezone); e != nil {
		return fmt.Errorf("timezone: %w", e)
	}
	if len(strings.Fields(p.Cron)) != 5 || strings.Contains(p.Cron, "TZ=") {
		return errors.New("use timezone field")
	}
	_, e := cron.ParseStandard(p.Cron)
	return e
}
func (p S3Profile) Validate() error {
	u, e := url.Parse(p.Endpoint)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return errors.New("endpoint must be an HTTPS origin")
	}
	if !ValidID(p.ID) || p.Bucket == "" || strings.ContainsAny(p.Bucket, "/\\ \r\n") || !ValidateRef(p.AccessKeyRef) || !ValidateRef(p.SecretKeyRef) {
		return errors.New("invalid S3 profile or file secret references")
	}
	return nil
}
func (r Repository) Validate() error {
	if !ValidID(r.ID) || !ValidID(r.ServerID) || !ValidID(r.ProfileID) || r.Prefix == "" || strings.HasPrefix(r.Prefix, "/") || path.Clean(r.Prefix) != r.Prefix || strings.HasPrefix(r.Prefix, "..") || strings.ContainsAny(r.Prefix, "\\\r\n") || !ValidateRef(r.PasswordRef) {
		return errors.New("invalid repository, prefix or password reference")
	}
	return nil
}

// Freshness compares the most recent scheduled instant, including DST behavior,
// against the last successful backup. A first backup is never shown as healthy.
func Freshness(p Plan, success, now time.Time) string {
	if success.IsZero() {
		return "never"
	}
	loc, e := time.LoadLocation(p.Timezone)
	if e != nil {
		return "unknown"
	}
	schedule, e := cron.ParseStandard("CRON_TZ=" + loc.String() + " " + p.Cron)
	if e != nil {
		return "unknown"
	}
	deadline := now.Add(-time.Duration(p.GraceMinutes) * time.Minute)
	next := schedule.Next(success.In(loc))
	if next.IsZero() {
		return "unknown"
	}
	if !next.After(deadline) {
		return "stale"
	}
	return "fresh"
}
