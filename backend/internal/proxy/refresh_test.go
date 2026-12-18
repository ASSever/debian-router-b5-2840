package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestSubscriptionRefreshPolicy(t *testing.T) {
	for _, s := range []string{"https://127.0.0.1/x", "https://[::1]/", "http://test.invalid", "https://10.2.0.1", "https://169.254.1.1", "https://[fe80::1]/", "https://user:pass@example.org", "https://host:8443/path", "https://host/#x"} {
		if _, err := Fetch(t.Context(), s); err != ErrInvalidURL {
			t.Fatal("unexpected URL result", err)
		}
	}
	t.Setenv("ROUTER_PROXY_INTERNAL_SOURCE", "feed.test=10.4.0.1")
	if _, err := FetchSource(t.Context(), "https://other.test/", true); err != ErrInvalidURL {
		t.Fatal("host policy ignored")
	}
	pin := netip.MustParseAddr("10.4.0.1")
	if !allowedFeedAddress(pin, pin) || allowedFeedAddress(pin, netip.Addr{}) || allowedFeedAddress(netip.MustParseAddr("10.4.0.2"), pin) {
		t.Fatal("pin mismatch")
	}
}
func TestSubscriptionBackoff(t *testing.T) {
	now := time.Unix(1000, 0)
	s := Subscription{Report: Report{ID: "v", Sources: []Source{{ID: "id", Name: "label"}}}}
	if err := s.Remember("id", "https://127.0.0.1/private-token", false, 1, now); err != nil {
		t.Fatal(err)
	}
	if s.Due(now) != "" || s.Due(now.Add(time.Minute)) != "id" {
		t.Fatal("wrong schedule")
	}
	active := func(context.Context) (Profile, error) { t.Fatal("invalid feed reached apply"); return Profile{}, nil }
	if _, err := s.Refresh(t.Context(), "id", now, active); !errors.Is(err, ErrRefreshLimited) {
		t.Fatal("manual limit")
	}
	next, err := s.Refresh(t.Context(), "id", now.Add(time.Minute), active)
	if err != ErrInvalidURL || next.Report.Sources[0].Next != 1180 || next.Report.ID != "v" {
		t.Fatal("incorrect failure state")
	}
	data, _ := json.Marshal(next.Report)
	if strings.Contains(string(data), "private-token") {
		t.Fatal("private feed leaked")
	}
	if next.Schedule("id", 0, now) != nil || next.Due(now.Add(24*time.Hour)) != "" {
		t.Fatal("scheduled after disable")
	}
	if next.Schedule("id", -1, now) == nil || next.Schedule("id", 10081, now) == nil {
		t.Fatal("interval bounds")
	}
}
