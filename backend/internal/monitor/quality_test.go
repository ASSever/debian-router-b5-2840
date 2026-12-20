package monitor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestQualityAndBackoff(t *testing.T) {
	rows := []Sample{
		{Target: "a", Result: OK, DurationMS: 45},
		{Target: "a", Result: DNSFailed, Details: Details{TimedOut: true}},
		{Target: "a", Result: OK, DurationMS: 15},
		{Target: "a", Result: OK, Details: Details{Revision: "obsolete"}},
		{Target: "b", Result: OK},
	}
	q := summarize(rows, "a", "")
	if q.Attempts != 3 || q.Timeouts != 1 || *q.Latency != 30 || *q.Jitter != 30 || q.Loss < 33 || q.Loss > 34 {
		t.Fatal(q)
	}
	if empty := summarize(rows, "missing", ""); empty.Latency != nil || empty.Jitter != nil {
		t.Fatal(empty)
	}
	now := time.Now()
	s := NewScheduler(Config{IntervalSeconds: 1})
	for _, seconds := range []int{2, 4, 8, 8, 8} {
		s.record(rows[1], now)
		if s.next["a"].Sub(now) != time.Duration(seconds)*time.Second {
			t.Fatal(s.next)
		}
	}
	s.record(rows[0], now)
	if s.next["a"].Sub(now) != time.Second {
		t.Fatal("failed to recover")
	}
}

func TestRejectInvalidProbeAndUntrustedTLS(t *testing.T) {
	for _, target := range []Target{
		{Kind: "dns", Address: "example.test:53", Query: "query.test"},
		{Kind: "tcp", Path: "management", Address: "example.test:80"},
		{Kind: "icmp", Address: "::1%eth0"},
		{Kind: "https", Address: "example.test:443", TLSName: "user@other.test"},
		{Kind: "shell", Address: "example.test:22"},
	} {
		target.Name = "a"
		cfg := Config{Targets: []Target{target}, IntervalSeconds: 1, TimeoutSeconds: 1}
		if cfg.validate() == nil {
			t.Fatal(target)
		}
	}
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	cfg := Config{Targets: []Target{{Name: "secure", Kind: "https", Address: strings.TrimPrefix(server.URL, "https://")}}, IntervalSeconds: 1, TimeoutSeconds: 2}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	sample := NewProber(cfg).check(context.Background(), cfg.Targets[0])
	if sample.Result != "tls_failed" || sample.Transport != OK {
		t.Fatal(sample)
	}
}

func TestDetailsSurviveAndLegacyDeletePrunes(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	h, err := OpenHistory(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	now := time.Now().UTC().Truncate(time.Millisecond)
	row := Sample{Target: "wan", CheckedAt: now, Details: Details{Family: 6, Kind: "dns", Path: "wan", TimedOut: true}}
	if err = h.Save(ctx, []Sample{row}, now); err != nil {
		t.Fatal(err)
	}
	got, err := ReadHistory(ctx, dir, 1)
	if err != nil || len(got) != 1 || got[0] != row {
		t.Fatal(got, err)
	}
	if _, err = h.db.Exec("DELETE FROM checks"); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = h.db.QueryRow("SELECT count(*) FROM probe_details").Scan(&count); err != nil || count != 0 {
		t.Fatal(err, count)
	}
}
