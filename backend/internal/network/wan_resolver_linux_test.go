package network

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestWANResolverControl(t *testing.T) {
	timeout := &net.DNSError{IsTimeout: true}
	for _, tc := range []struct {
		name     string
		err      error
		positive [3]bool
		calls    int
		want     bool
	}{
		{"normal", nil, [3]bool{true}, 1, true},
		{"empty", nil, [3]bool{}, 1, false},
		{"negative", errors.New("no such host"), [3]bool{}, 1, false},
		{"selective timeout", timeout, [3]bool{false, true, true}, 3, true},
		{"TCP unavailable", timeout, [3]bool{}, 2, false},
		{"UDP unavailable", timeout, [3]bool{false, true, false}, 3, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			want := [][2]string{{"example.com.", ""}, {"example.com.", "tcp4"}, {"example.org.", "udp4"}}
			got := verifyWANResolver(t.Context(), func(ctx context.Context, name, transport string) (bool, error) {
				if _, ok := ctx.Deadline(); !ok || calls >= tc.calls || want[calls] != [2]string{name, transport} {
					t.Fatalf("unexpected probe %d: %s %s", calls, name, transport)
				}
				calls++
				if calls == 1 {
					return tc.positive[0], tc.err
				}
				return tc.positive[calls-1], nil
			})
			if got != tc.want || calls != tc.calls {
				t.Fatalf("healthy=%t calls=%d", got, calls)
			}
		})
	}
}

func TestWANResolverCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	calls := 0
	if verifyWANResolver(ctx, func(context.Context, string, string) (bool, error) {
		calls++
		cancel()
		return false, context.DeadlineExceeded
	}) || calls != 1 {
		t.Fatal("retried a cancelled probe")
	}
}
