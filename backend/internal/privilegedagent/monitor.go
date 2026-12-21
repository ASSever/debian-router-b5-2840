package privilegedagent

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/monitor"
)

// Only decode the daemon's bounded snapshot. Never open its SQLite database as root.
func SendMonitor(ctx context.Context, socket string, c *monitor.Change) (Response, error) {
	return sendRequest(ctx, socket, Request{Operation: "monitor-save", MonitorChange: c})
}

func monitorRequest(change *monitor.Change) Response {
	unavailable := Response{Error: "monitor_unavailable"}
	c, err := net.DialTimeout("unix", "/run/debian-router-monitor/status.sock", time.Second)
	if err != nil {
		return unavailable
	}
	defer c.Close()
	if err = c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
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
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	state := readUnitStates(ctx, []string{"debian-router-monitor.service"})[0]
	elapsed := time.Since(report.At)
	report.Stale = report.Stale || state.State != "active" || elapsed < 0 || elapsed > time.Duration(report.Config.IntervalSeconds*2+4*report.Config.TimeoutSeconds+10)*time.Second
	appendSwitches(ctx, &report)
	return Response{Monitor: &report}
}
