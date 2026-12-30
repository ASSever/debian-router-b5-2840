package privilegedagent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/vpn"
)

func TestOverviewTunnel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ch := make(chan *vpn.Panel, 1)
	if overviewResult(ctx, ch) != nil || summarizeTunnel(nil) != nil {
		t.Fatal("invented status")
	}
	p := &vpn.Panel{ObservedAt: time.Now(), Revision: "omit", Client: vpn.ClientStatus{Revision: "omit", KillSwitch: "off"}}
	ch <- p
	if overviewResult(ctx, ch) != p {
		t.Fatal("lost ready result")
	}
	for _, row := range []struct {
		server, client, stale bool
		guard, state, shown   string
	}{
		{false, false, false, "off", "off", "off"},
		{false, true, false, "tunnel_only", "client_active", "tunnel_only"},
		{true, false, false, "blocked", "server_active", "blocked"},
		{true, true, false, "other", "both_active", "unknown"},
		{true, false, true, "off", "unknown", "unknown"},
		{false, false, true, "blocked", "unknown", "blocked"},
	} {
		p.Client.Active, p.Server.Active, p.Client.Stale, p.Client.KillSwitch = row.client, row.server, row.stale, row.guard
		got := summarizeTunnel(p)
		data, err := json.Marshal(got)
		if err != nil || strings.Contains(string(data), "omit") || got.State != row.state || got.Guard != row.shown || got.At != p.ObservedAt {
			t.Fatal("unsafe tunnel observation")
		}
	}
}
