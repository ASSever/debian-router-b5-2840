package vpn

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/roles"
)

// A root-only maintenance switch for withdrawing the web controls without
// touching the CLI, guard, installed profiles or the ability to stop.
func restricted() bool {
	_, err := os.Lstat("/var/lib/debian-router-agent/vpn-maintenance")
	return !os.IsNotExist(err)
}

func (r Request) Stops() bool {
	return r.Action == "disable" || r.Action == "client-disable" || r.Action == "startup-cancel"
}

// ValidControl is deliberately narrower than the CLI. Never accept a command
// line, a private server key, an export operation or a raw network rule.
func ValidControl(r Request) bool {
	if len(r.Revision) != 64 || !id.MatchString(r.Revision[:32]) || !id.MatchString(r.Revision[32:]) {
		return false
	}
	expected := Request{Action: r.Action, Revision: r.Revision}
	switch r.Action {
	case "enable", "disable", "client-disable", "client-probe", "client-protect", "client-rollback", "client-auto", "server-auto", "startup-cancel":
	case "client-unprotect", "client-fallback":
		expected.ConfirmDirect = true
	case "client-enable":
		if r.Resolver != "" {
			addr, e := netip.ParseAddr(r.Resolver)
			if e != nil || !ipv4(addr) {
				return false
			}
		}
		expected.Resolver = r.Resolver
	case "client-import":
		if r.Selection == nil {
			return false
		}
		if _, _, err := parseClient(r.Config, *r.Selection); err != nil {
			return false
		}
		expected.Config, expected.Selection = r.Config, r.Selection
	case "client-edit":
		expected.PSKAction = r.PSKAction
		switch r.PSKAction {
		case "keep":
			if r.Selection == nil || !(ClientProfile{Selected: *r.Selection}).validSelection() {
				return false
			}
			expected.Selection = r.Selection
		case "remove":
			expected.Confirm = true
		case "set":
			if !validKey(r.PSK) {
				return false
			}
			expected.PSK, expected.Confirm = r.PSK, true
		default:
			return false
		}
	default:
		return false
	}
	return r == expected
}

// Called with the installation lock. Bind confirmations to both profiles,
// the local startup decision, the guard owner, port roles and DNS choice.
// Traffic counters and observation time must not invalidate a confirmation.
func observe(a roles.Resolver) (*Panel, error) {
	c, err := currentClient()
	if err != nil {
		return nil, err
	}
	s, err := current(root)
	if err != nil {
		return nil, err
	}
	p := &Panel{Client: c.status(a), Server: s.status(), Restricted: restricted()}
	policy, err := readStartup(StartupPath)
	if err != nil {
		p.Restricted = true
		p.Startup = startupReport{Mode: "unknown", Reason: "startup_record_invalid", ClientActive: p.Client.Active, ServerActive: p.Server.Active}
	} else {
		p.Startup = policy.report(a, false)
	}
	p.BlockReason = p.Startup.Reason
	if p.BlockReason == "" {
		switch p.Client.KillSwitch {
		case "unknown":
			p.BlockReason = "guard_unavailable"
		case "blocked":
			p.BlockReason = "client_protected"
		}
	}
	identity, err := json.Marshal([]any{"vpn-control-v1", a, p.Startup, p.Restricted,
		p.Server.Revision, p.Server.Stale, generationDigest(root, s.Revision),
		p.Client.Revision, p.Client.Stale, p.Client.KillSwitch, p.Client.Resolver, p.Client.DNSSource, generationDigest(clientRoot, c.Revision)})
	if err != nil {
		return nil, err
	}
	p.Revision = fmt.Sprintf("%x", sha256.Sum256(identity))
	p.ObservedAt = time.Now().UTC()
	return p, nil
}

// RunControl checks the combined revision inside the same maintenance
// section as the owner's compare-and-write. No second profile writer.
func RunControl(ctx context.Context, r Request, a roles.Resolver, stable maintenance) (*Panel, string) {
	if !ValidControl(r) {
		return nil, "vpn_invalid"
	}
	var result *Panel
	code := "vpn_changed"
	err := stable(func() error {
		before, e := observe(a)
		if e != nil {
			return e
		}
		if ctx.Err() != nil {
			code = "vpn_unavailable"
			return ctx.Err()
		}
		if r.Revision != before.Revision {
			return conflict
		}
		if before.Restricted && !r.Stops() && r.Action != "client-probe" {
			code = "vpn_restricted"
			return conflict
		}
		probe := ""
		switch r.Action {
		case "client-auto", "server-auto", "startup-cancel":
			args := []string{r.Action, before.Startup.Revision}
			switch r.Action {
			case "client-auto":
				args = append(args, before.Client.Revision)
			case "server-auto":
				args = append(args, before.Server.Revision)
			default:
				args[0] = "cancel"
			}
			_, e = startupChange(args, a)
		default:
			r.Revision = before.Server.Revision
			if strings.HasPrefix(r.Action, "client-") {
				r.Revision = before.Client.Revision
			}
			var data []byte
			data, e = executeLocked(ctx, r, a)
			if e == nil && r.Action == "client-probe" {
				var tested ClientStatus
				if json.Unmarshal(data, &tested) != nil {
					return stale
				}
				probe = tested.Probe
			}
		}
		if e != nil {
			code = panelError(e)
			return e
		}
		code = "vpn_unavailable"
		result, e = observe(a)
		if e == nil && probe != "" && result.Revision == before.Revision {
			result.Client.Probe = probe
		}
		return e
	})
	if err != nil {
		return nil, code
	}
	return result, ""
}
