package main

import (
	"context"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/proxy"
	"testing"
	"time"
)

func TestProxyBatchBoundsAndCancellation(t *testing.T) {
	var p probePool
	servers := make([]proxy.Server, maxBatch)
	for i := range servers {
		servers[i].Line = i + 1
	}
	started := make(chan int, maxBatch)
	probe := func(ctx context.Context, s proxy.Server) proxy.CheckResult {
		started <- s.Line
		<-ctx.Done()
		return proxy.CheckResult{Line: s.Line, Status: "failed", Reason: "canceled"}
	}
	if p.start("rev", append(servers, proxy.Server{}), probe) || !p.start("rev", servers, probe) {
		t.Fatal("queue bound")
	}
	defer p.stop("")
	for range parallelChecks {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("worker missing")
		}
	}
	batch := p.snapshot()
	if p.reserveSingle() || p.start("rev", servers, probe) || p.stop("old") || !batch.Running || batch.Generation == "" || batch.Target != proxy.CheckURL {
		t.Fatal("overlap or stale cancellation")
	}
	if !p.stop(batch.Generation) || len(started) != 0 {
		t.Fatal("worker bound")
	}
	done := p.snapshot()
	if done.Running || len(done.Results) != maxBatch {
		t.Fatal("unfinished")
	}
	for _, r := range done.Results {
		if r.Reason != "canceled" {
			t.Fatal("uncanceled")
		}
	}
	if !p.reserveSingle() || p.start("rev", servers, probe) {
		t.Fatal("single overlap")
	}
	p.releaseSingle()
}
