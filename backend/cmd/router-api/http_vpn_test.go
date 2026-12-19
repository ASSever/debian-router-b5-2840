package main

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestVPNOneTime(t *testing.T) {
	var g vpnGrants
	now := time.Now()
	grant := vpnGrant{[32]byte{1}, "r1", "peer", "qr"}
	token := g.issue(now, grant)
	var wg sync.WaitGroup
	var ok atomic.Int32
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if g.consume(now, token, grant) {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatal("replay")
	}
	if g.consume(now.Add(30*time.Second), g.issue(now, grant), grant) {
		t.Fatal("expired")
	}
	for _, other := range []vpnGrant{{[32]byte{2}, "r1", "peer", "qr"}, {[32]byte{1}, "r1", "peer", "export"}, {[32]byte{1}, "r2", "peer", "qr"}, {[32]byte{1}, "r1", "other", "qr"}} {
		if g.consume(now, g.issue(now, grant), other) {
			t.Fatal("scope")
		}
	}
}
