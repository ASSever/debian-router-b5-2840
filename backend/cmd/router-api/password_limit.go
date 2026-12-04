package main

import (
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

const (
	sourceBurst      = 6
	sourceRefill     = 5 * time.Second
	passwordBurst    = 12
	passwordRefill   = time.Second
	maxPasswordWork  = 2
	maxSources       = 256
	sourceTTL        = time.Minute
	sourceGCInterval = 15 * time.Second
)

type passwordBucket struct {
	tokens int
	refill time.Time
}

func (bucket *passwordBucket) topUp(now time.Time, capacity int, interval time.Duration) {
	if bucket.refill.IsZero() {
		bucket.tokens, bucket.refill = capacity, now
		return
	}
	if elapsed := now.Sub(bucket.refill) / interval; elapsed > 0 {
		bucket.tokens = min(capacity, bucket.tokens+int(elapsed))
		bucket.refill = bucket.refill.Add(elapsed * interval)
	}
}

type sourceBudget struct {
	bucket   passwordBucket
	lastUsed time.Time
}

type passwordLimiter struct {
	mu       sync.Mutex
	sources  map[netip.Addr]sourceBudget
	global   passwordBucket
	inFlight int
	nextGC   time.Time
}

// passwordSource uses the actual peer, independent of client-supplied headers.
func passwordSource(remote string) netip.Addr {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return netip.Addr{}
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().Addr()
	}
	return addr
}

func (l *passwordLimiter) acquire(now time.Time, source netip.Addr, cost int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !now.Before(l.nextGC) {
		for addr, entry := range l.sources {
			if now.Sub(entry.lastUsed) >= sourceTTL {
				delete(l.sources, addr)
			}
		}
		l.nextGC = now.Add(sourceGCInterval)
	}
	if l.inFlight >= maxPasswordWork {
		return false
	}
	l.global.topUp(now, passwordBurst, passwordRefill)
	if l.global.tokens < cost {
		return false
	}
	entry, known := l.sources[source]
	if !known && len(l.sources) >= maxSources {
		return false
	}
	entry.bucket.topUp(now, sourceBurst, sourceRefill)
	if entry.bucket.tokens == 0 {
		return false
	}
	if l.sources == nil {
		l.sources = make(map[netip.Addr]sourceBudget)
	}
	entry.bucket.tokens--
	entry.lastUsed = now
	l.sources[source] = entry
	l.global.tokens -= cost
	l.inFlight++
	return true
}

func (l *passwordLimiter) release() {
	l.mu.Lock()
	l.inFlight--
	l.mu.Unlock()
}

func (a *api) admitPasswordCheck(w http.ResponseWriter, r *http.Request, cost int) bool {
	if a.passwords.acquire(a.now(), passwordSource(r.RemoteAddr), cost) {
		return true
	}
	w.Header().Set("Retry-After", "10")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too_many_attempts"})
	return false
}
