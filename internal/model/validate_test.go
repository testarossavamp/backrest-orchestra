package model

import (
	"testing"
	"time"
)

func TestFreshnessScheduleTimezoneAndNever(t *testing.T) {
	p := Plan{Cron: "0 2 * * *", Timezone: "Europe/Moscow", GraceMinutes: 60}
	parse := func(s string) time.Time {
		x, e := time.Parse(time.RFC3339, s)
		if e != nil {
			t.Fatal(e)
		}
		return x
	}
	success := parse("2026-12-08T23:10:00Z")
	for _, tc := range []struct{ now, want string }{{"2026-12-09T22:59:00Z", "fresh"}, {"2026-12-09T23:59:00Z", "fresh"}, {"2026-12-10T00:01:00Z", "stale"}} {
		if got := Freshness(p, success, parse(tc.now)); got != tc.want {
			t.Errorf("%s: %s", tc.now, got)
		}
	}
	if Freshness(p, time.Time{}, time.Now()) != "never" {
		t.Fatal("missing success is healthy")
	}
}
func TestFreshnessDST(t *testing.T) {
	p := Plan{Cron: "30 2 * * *", Timezone: "Europe/Berlin"}
	last, _ := time.Parse(time.RFC3339, "2026-03-28T01:31:00Z")
	now, _ := time.Parse(time.RFC3339, "2026-03-29T10:00:00Z")
	if Freshness(p, last, now) != "fresh" {
		t.Fatal("nonexistent DST schedule counted as missed")
	}
}
func TestSecretReferences(t *testing.T) {
	for _, v := range []string{"file:relative", "file:/etc/../password", "${TOKEN}", "file:/etc/${SECRET}"} {
		if ValidateRef(v) {
			t.Errorf("accepted %q", v)
		}
	}
}
