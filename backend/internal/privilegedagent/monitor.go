package privilegedagent

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/monitor"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

// Only decode the daemon's bounded snapshot. Never open its SQLite database as root.
func SendMonitor(ctx context.Context, socket string, c *monitor.Change) (Response, error) {
	return sendRequest(ctx, socket, Request{Operation: "monitor-save", MonitorChange: c})
}

// The agent serializes its requests. Give these independent reads
// separate deadlines inside one operation so neither can monopolize it.
// No change request or monitor event log is needed for an overview.
func overviewSources(manager *network.StaticWANManager) Response {
	tunnel := observeTunnel()
	m := make(chan *monitor.Report, 1)
	go func() {
		m <- monitorExchange(nil, time.Now().Add(540*time.Millisecond)).Monitor
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 780*time.Millisecond)
	defer cancel()
	var reply Response
	if manager != nil {
		if profile, err := manager.ObserveWANProfile(ctx); err == nil {
			reply.WANProfile = &profile
		}
	}
	reply.Monitor = overviewResult(ctx, m)
	reply.OverviewVPN = overviewResult(ctx, tunnel)
	return reply
}

// A result already in the buffer is usable even if another source has
// spent the rest of the budget.
func overviewResult[T any](ctx context.Context, ch <-chan *T) *T {
	select {
	case value := <-ch:
		return value
	case <-ctx.Done():
		select {
		case value := <-ch:
			return value
		default:
			return nil
		}
	}
}

func monitorRequest(change *monitor.Change) Response {
	return monitorExchange(change, time.Time{})
}

func monitorExchange(change *monitor.Change, deadline time.Time) Response {
	unavailable := Response{Error: "monitor_unavailable"}
	dialer := net.Dialer{Timeout: time.Second, Deadline: deadline}
	c, err := dialer.Dial("unix", "/run/debian-router-monitor/status.sock")
	if err != nil {
		return unavailable
	}
	defer c.Close()
	limit := deadline
	if limit.IsZero() {
		limit = time.Now().Add(2 * time.Second)
	}
	if err = c.SetDeadline(limit); err != nil {
		return unavailable
	}
	if json.NewEncoder(c).Encode(struct{ Change *monitor.Change }{change}) != nil || c.(*net.UnixConn).CloseWrite() != nil {
		return unavailable
	}
	data, err := io.ReadAll(io.LimitReader(c, 512<<10))
	if change != nil {
		var reply struct {
			Error  string
			Config *monitor.Config
		}
		if err != nil || json.Unmarshal(data, &reply) != nil {
			return unavailable
		}
		if reply.Error != "" {
			return Response{Error: reply.Error}
		}
		if reply.Config == nil || reply.Config.Revision() != change.Config.Revision() {
			return unavailable
		}
		return Response{MonitorConfig: reply.Config}
	}
	var report monitor.Report
	if err != nil || json.Unmarshal(data, &report) != nil || report.Revision != report.Config.Revision() {
		return unavailable
	}
	if deadline.IsZero() {
		limit = time.Now().Add(2 * time.Second)
	}
	ctx, cancel := context.WithDeadline(context.Background(), limit)
	defer cancel()
	state := readUnitStates(ctx, []string{"debian-router-monitor.service"})[0]
	elapsed := time.Since(report.At)
	report.Stale = report.Stale || state.State != "active" || elapsed < 0 || elapsed > time.Duration(report.Config.IntervalSeconds*2+4*report.Config.TimeoutSeconds+10)*time.Second
	if deadline.IsZero() {
		appendSwitches(ctx, &report)
	} else {
		report.Events = nil
		report.Quality = nil
	}
	return Response{Monitor: &report}
}
