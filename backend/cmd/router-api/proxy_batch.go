package main

import (
	"context"
	"crypto/rand"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
)

const maxBatch = 32
const parallelChecks = 2

type batchReport struct {
	Generation string        `json:"generation"`
	Revision   string        `json:"revision"`
	Target     string        `json:"target"`
	Running    bool          `json:"running"`
	Stale      bool          `json:"stale"`
	Results    []probeResult `json:"results"`
}

type probeResult struct {
	proxy.CheckResult
	CheckedAt int64 `json:"checked_at,omitempty"`
}

// One API instance serves every listener. Single checks reserve the same pool.
type probePool struct {
	mu     sync.Mutex
	single bool
	report batchReport
	cancel context.CancelFunc
	done   chan struct{}
}

func (p *probePool) reserveSingle() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.single || p.report.Running {
		return false
	}
	p.single = true
	return true
}

func (p *probePool) releaseSingle() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.single = false
}

func (p *probePool) snapshot() batchReport {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.report
	out.Results = slices.Clone(out.Results)
	return out
}

func (p *probePool) stop(generation string) bool {
	p.mu.Lock()
	if !p.report.Running || (generation != "" && generation != p.report.Generation) {
		p.mu.Unlock()
		return false
	}
	p.cancel()
	done := p.done
	p.mu.Unlock()
	<-done
	return true
}

type probeFunc func(context.Context, proxy.Server) proxy.CheckResult

func (p *probePool) start(revision string, servers []proxy.Server, check probeFunc) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.single || p.report.Running || len(servers) == 0 || len(servers) > maxBatch {
		return false
	}
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	p.done = make(chan struct{})
	p.report = batchReport{Revision: revision, Generation: rand.Text(), Target: proxy.CheckURL, Running: true}
	jobs := make(chan int, len(servers))
	for i, s := range servers {
		p.report.Results = append(p.report.Results, probeResult{CheckResult: proxy.CheckResult{Line: s.Line, Status: "queued"}})
		jobs <- i
	}
	close(jobs)
	var wg sync.WaitGroup
	for range min(parallelChecks, len(servers)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				p.mu.Lock()
				p.report.Results[i].Status = "checking"
				p.mu.Unlock()
				result := check(ctx, servers[i])
				p.mu.Lock()
				p.report.Results[i] = probeResult{CheckResult: result, CheckedAt: time.Now().Unix()}
				p.mu.Unlock()
			}
		}()
	}
	go func() {
		wg.Wait()
		cancel()
		p.mu.Lock()
		defer p.mu.Unlock()
		for i, r := range p.report.Results {
			if r.Status == "queued" {
				p.report.Results[i].Status = "failed"
				p.report.Results[i].Reason = "canceled"
			}
		}
		p.report.Running = false
		close(p.done)
	}()
	return true
}

func (a *api) batchChecks(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && !sameOrigin(r) {
		proxyImportError(w, 403, "origin_rejected")
		return
	}
	if !a.authorizeAdministrator(w, r) {
		return
	}
	if r.Method == http.MethodPost {
		var req struct {
			Revision string `json:"revision"`
			Servers  []int  `json:"servers"`
			Cancel   string `json:"cancel"`
		}
		if decodeJSON(w, r, &req) != nil {
			proxyImportError(w, 400, "invalid_request")
			return
		}
		if req.Cancel != "" {
			if len(req.Servers) != 0 || req.Revision != "" || len(req.Cancel) > 64 {
				proxyImportError(w, 400, "invalid_request")
				return
			}
			if !a.probes.stop(req.Cancel) {
				proxyImportError(w, 409, "generation_changed")
				return
			}
		} else {
			if req.Revision == "" || len(req.Revision) > 64 || len(req.Servers) == 0 || len(req.Servers) > maxBatch {
				proxyImportError(w, 400, "invalid_request")
				return
			}
			if !a.proxyImportLock.TryLock() {
				proxyImportError(w, 409, "subscription_busy")
				return
			}
			defer a.proxyImportLock.Unlock()
			catalog, err := proxy.LoadCatalog(proxyStateDirectory())
			if err != nil {
				proxyImportError(w, 500, "subscription_storage_failed")
				return
			}
			if catalog.Report.ID != req.Revision {
				proxyImportError(w, 409, "subscription_changed")
				return
			}
			byID := map[int]proxy.Server{}
			for _, s := range catalog.Servers {
				byID[s.Line] = s
			}
			servers := make([]proxy.Server, 0, len(req.Servers))
			for _, id := range req.Servers {
				s, ok := byID[id]
				if !ok {
					proxyImportError(w, 400, "invalid_request")
					return
				}
				delete(byID, id)
				servers = append(servers, s)
			}
			if !a.probes.start(req.Revision, servers, func(ctx context.Context, s proxy.Server) proxy.CheckResult {
				return proxy.CheckServer(ctx, proxy.InstalledSingBox(), s)
			}) {
				proxyImportError(w, 409, "subscription_busy")
				return
			}
		}
	}
	out := a.probes.snapshot()
	if out.Generation != "" {
		report, err := proxy.ReadReport(proxyStateDirectory())
		out.Stale = err != nil || report.ID != out.Revision
	}
	writeJSON(w, 200, out)
}
