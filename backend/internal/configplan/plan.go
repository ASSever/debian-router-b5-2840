// Package configplan builds and rechecks previews. It has no apply operation.
package configplan

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/desiredstate"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

const Lifetime = 2 * time.Minute

var (
	ErrStale       = errors.New("plan_stale")
	ErrInterface   = errors.New("unknown_interface")
	ErrOverlap     = errors.New("subnet_overlap")
	ErrLANRequired = errors.New("plan_lan_required")
	ErrUnavailable = errors.New("plan_unavailable")
	ErrBusy        = errors.New("plan_busy")
)

type Options struct {
	WANInterface string                 `json:"wan_interface,omitempty"`
	LANInterface string                 `json:"lan_interface,omitempty"`
	Routing      *network.RoutingConfig `json:"routing_check,omitempty"`
	Firewall     *network.FirewallRules `json:"firewall_check,omitempty"`
}

type Change struct {
	Object       string   `json:"object"`
	Applied      any      `json:"applied"`
	Desired      any      `json:"desired"`
	Resources    []string `json:"resources"`
	Dependencies []string `json:"dependencies"`
}

type Plan struct {
	Revision  int64                   `json:"revision"`
	ExpiresAt time.Time               `json:"expires_at"`
	ID        string                  `json:"plan_id"`
	Changes   []Change                `json:"changes"`
	Checks    []string                `json:"checks"`
	Warnings  []desiredstate.Conflict `json:"warnings"`
}

type Planner struct {
	observe func(context.Context) (Observed, error)
	key     [32]byte
	slots   chan struct{}
}

func New(observe func(context.Context) (Observed, error)) *Planner {
	p := &Planner{observe: observe, slots: make(chan struct{}, 4)}
	rand.Read(p.key[:])
	return p
}

// Preview re-observes state for every request. When id is provided, it must
// bind the same revision, inputs and observations within its original expiry.
func (p *Planner) Preview(ctx context.Context, saved desiredstate.Snapshot, options Options, id string, now time.Time) (Plan, error) {
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		return Plan{}, ErrBusy
	}
	expires := now.Add(Lifetime).Unix()
	if id != "" {
		stamp, _, found := strings.Cut(id, ".")
		unix, err := strconv.ParseInt(stamp, 10, 64)
		if !found || len(id) > 85 || err != nil || unix <= now.Unix() || unix > expires {
			return Plan{}, ErrStale
		}
		expires = unix
	}
	observed, err := p.observe(ctx)
	if err != nil {
		return Plan{}, ErrUnavailable
	}
	encoded, err := json.Marshal(struct {
		Snapshot desiredstate.Snapshot
		Options  Options
		Observed Observed
	}{saved, options, observed})
	if err != nil {
		return Plan{}, ErrUnavailable
	}
	prefix := strconv.FormatInt(expires, 10) + "."
	mac := hmac.New(sha256.New, p.key[:])
	mac.Write([]byte(prefix))
	mac.Write(encoded)
	currentID := prefix + hex.EncodeToString(mac.Sum(nil))
	if id != "" && !hmac.Equal([]byte(id), []byte(currentID)) {
		return Plan{}, ErrStale
	}

	plan := Plan{Revision: saved.Revision, ID: currentID, ExpiresAt: time.Unix(expires, 0).UTC(),
		Changes: []Change{}, Checks: []string{}, Warnings: append([]desiredstate.Conflict{}, observed.Config.Conflicts...)}
	if err := plan.build(saved.Document, options, observed); err != nil {
		return Plan{}, err
	}
	return plan, nil
}

func (p *Plan) build(doc desiredstate.Document, options Options, seen Observed) error {
	if err := doc.Validate(); err != nil {
		return err
	}
	needWAN := doc.WAN.Mode != desiredstate.WANUnknown || options.Routing != nil
	needLAN := doc.LAN != nil || options.Routing != nil || options.Firewall != nil
	wan := seen.link(network.StaticWANInterface)
	lan := seen.link(network.LANInterface)
	if invalidBinding(options.WANInterface, network.StaticWANInterface, wan, needWAN) ||
		invalidBinding(options.LANInterface, network.LANInterface, lan, needLAN) {
		return ErrInterface
	}
	applied := seen.Config.Document
	if seen.WANProfile.File != "/etc/systemd/network/10-wan.network" || len(seen.WANProfile.DropIns) != 0 {
		applied.WAN = desiredstate.WAN{Mode: desiredstate.WANUnknown}
	}
	if seen.LANProfile.File != network.LANProfilePath || len(seen.LANProfile.DropIns) != 0 {
		applied.LAN = nil
	}
	if needWAN && applied.WAN.Mode == desiredstate.WANUnknown {
		p.warn("wan", "applied_profile_unconfirmed")
	}
	if needLAN && applied.LAN == nil {
		p.warn("lan", "applied_profile_unconfirmed")
	}
	if err := validateDependencies(doc, applied, options, seen, wan); err != nil {
		return err
	}
	p.Checks = append(p.Checks, "schema", "interfaces", "connected_subnets")
	if options.Routing != nil {
		p.Checks = append(p.Checks, "routing_validation_only")
	}
	if options.Firewall != nil {
		p.Checks = append(p.Checks, "firewall_validation_only")
	}
	if doc.WAN.Mode != desiredstate.WANUnknown && !reflect.DeepEqual(doc.WAN, applied.WAN) {
		p.Changes = append(p.Changes, Change{"wan", applied.WAN, doc.WAN,
			[]string{"networkd:10-wan.network"}, []string{network.StaticWANInterface, "systemd-networkd"}})
		if doc.WAN.Mode == desiredstate.WANPPPoE {
			p.warn("wan", "pppoe_requires_legacy_operation")
		}
	}
	if doc.LAN != nil && !reflect.DeepEqual(doc.LAN, applied.LAN) {
		p.Changes = append(p.Changes, Change{"lan", applied.LAN, doc.LAN,
			[]string{"networkd:20-lan.network", "nft:inet:debian_router_lan", "unit:debian-router-lan-dnsmasq.service"},
			[]string{network.LANInterface, "wan", "systemd-networkd", "firewall", "routing"}})
	}
	if doc.Proxy != "" && doc.Proxy != applied.Proxy {
		p.Changes = append(p.Changes, Change{"proxy", applied.Proxy, doc.Proxy,
			[]string{"proxy-subscription"}, []string{"external_secret_store"}})
		p.warn("proxy", "secret_reference_presence_only")
	}
	return p.stageProfiles(doc)
}

func (p *Plan) warn(object, reason string) {
	p.Warnings = append(p.Warnings, desiredstate.Conflict{Object: object, Reason: reason})
}

func invalidBinding(requested, installed string, link *Link, required bool) bool {
	return (requested != "" && requested != installed) || ((required || requested != "") && link == nil)
}

func validateDependencies(doc, applied desiredstate.Document, options Options, seen Observed, wan *Link) error {
	effectiveLAN := doc.LAN
	if effectiveLAN == nil {
		effectiveLAN = applied.LAN
	}
	if (options.Routing != nil || options.Firewall != nil) && effectiveLAN == nil {
		return ErrLANRequired
	}
	var upstream []string
	if wan != nil {
		upstream = wan.Prefixes
	}
	if doc.WAN.Static != nil {
		address := netip.MustParsePrefix(doc.WAN.Static.Address)
		if seen.overlaps(address, network.StaticWANInterface) ||
			(effectiveLAN != nil && address.Overlaps(netip.MustParsePrefix(effectiveLAN.Settings.Address))) {
			return ErrOverlap
		}
		upstream = []string{address.String()}
	}
	if doc.LAN != nil && seen.overlaps(netip.MustParsePrefix(doc.LAN.Settings.Address), network.LANInterface) {
		return ErrOverlap
	}
	if options.Routing != nil {
		if err := network.ValidateRoutingPreview(effectiveLAN.Settings, *options.Routing, upstream); err != nil {
			return err
		}
		if ipv6 := options.Routing.IPv6; ipv6 != nil {
			if seen.overlaps(netip.MustParsePrefix(ipv6.WANAddress), network.StaticWANInterface) ||
				seen.overlaps(netip.MustParsePrefix(ipv6.LANPrefix), network.LANInterface) {
				return ErrOverlap
			}
		}
	}
	if options.Firewall != nil {
		return network.ValidateFirewallPreview(effectiveLAN.Settings, *options.Firewall)
	}
	return nil
}

func (s Observed) overlaps(candidate netip.Prefix, owner string) bool {
	for _, link := range s.Links {
		if link.Name == owner {
			continue
		}
		for _, raw := range link.Prefixes {
			if prefix, err := netip.ParsePrefix(raw); err == nil && candidate.Overlaps(prefix) {
				return true
			}
		}
	}
	return false
}

func (p *Plan) stageProfiles(doc desiredstate.Document) error {
	if doc.WAN.Static == nil && doc.WAN.Mode != desiredstate.WANDHCP && doc.LAN == nil {
		return nil
	}
	dir, err := os.MkdirTemp("", "router-plan-")
	if err != nil {
		return ErrUnavailable
	}
	defer os.RemoveAll(dir)
	profiles := filepath.Join(dir, "etc", "systemd", "network")
	if err := os.MkdirAll(profiles, 0700); err != nil {
		return ErrUnavailable
	}
	if doc.WAN.Static != nil {
		profile, err := network.RenderStaticWAN(*doc.WAN.Static)
		if err != nil || os.WriteFile(filepath.Join(profiles, "10-wan.network"), profile, 0600) != nil {
			return ErrUnavailable
		}
		p.Checks = append(p.Checks, "static_wan_profile_staged")
	} else if doc.WAN.Mode == desiredstate.WANDHCP {
		profile := []byte("[Match]\nName=" + network.StaticWANInterface + "\n\n[Network]\nDHCP=ipv4\n")
		if err := os.WriteFile(filepath.Join(profiles, "10-wan.network"), profile, 0600); err != nil {
			return ErrUnavailable
		}
		p.Checks = append(p.Checks, "dhcp_wan_profile_staged")
	}
	if doc.LAN != nil {
		profile, err := network.PreviewLAN(doc.LAN.Settings)
		if err != nil || os.WriteFile(filepath.Join(profiles, "20-lan.network"), profile, 0600) != nil {
			return ErrUnavailable
		}
		p.Checks = append(p.Checks, "lan_profile_staged")
	}
	staged, err := desiredstate.InspectLegacy(dir)
	if err != nil ||
		((doc.WAN.Static != nil || doc.WAN.Mode == desiredstate.WANDHCP) && !reflect.DeepEqual(staged.Document.WAN, doc.WAN)) ||
		(doc.LAN != nil && !reflect.DeepEqual(staged.Document.LAN, doc.LAN)) {
		return ErrUnavailable
	}
	return nil
}
