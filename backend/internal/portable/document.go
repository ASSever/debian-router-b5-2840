// Package portable describes an editable file, not live device state. It has
// no agent, storage or HTTP operations. Validation never resolves a secret.
package portable

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/devices"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

const Format = "b5.configuration"
const Schema = 1
const Limit = 2 << 20

type Document struct {
	Format   string   `json:"format" spec:"b5.configuration"`
	Schema   int      `json:"schema" spec:"1, версия контракта"`
	Sections Sections `json:"sections" spec:"только настройки, без состояния и ревизии"`
}

type Sections struct {
	Services *Services           `json:"services,omitempty" spec:"параметры служб из подтверждённых источников"`
	Network  *NetworkOptions     `json:"network,omitempty" spec:"настройки сети, требуют профили WAN и LAN"`
	WAN      *WAN                `json:"wan,omitempty" spec:"профиль внешней роли"`
	LAN      *LAN                `json:"lan,omitempty" spec:"профиль внутренней роли"`
	Proxy    *Proxy              `json:"proxy,omitempty" spec:"ссылка на существующую подписку"`
	Devices  *Collection[Device] `json:"devices,omitempty" spec:"множество по id, до 2048 профилей"`
	Rules    *Collection[Rule]   `json:"rules,omitempty" spec:"до 32 правил, порядок значим"`
}

type WAN struct {
	Port        string  `json:"port_ref" spec:"wan, логическая роль"`
	Mode        string  `json:"mode" spec:"dhcp, static или pppoe"`
	Static      *Static `json:"static,omitempty" spec:"только для static, обязательно"`
	Credentials *string `json:"credentials_ref,omitempty" spec:"только для pppoe, обязательно pppoe-credentials"`
}
type Static struct {
	Address string   `json:"address" spec:"IPv4 с префиксом 1–30"`
	Gateway string   `json:"gateway" spec:"другой узел той же подсети IPv4"`
	DNS     []string `json:"dns" spec:"1–4 различных IPv4 в порядке приоритета"`
}
type LAN struct {
	Port      string `json:"port_ref" spec:"lan, логическая роль"`
	Uplink    string `json:"uplink_ref" spec:"wan, логическая роль"`
	Address   string `json:"address" spec:"IPv4 с префиксом 1–30"`
	PoolStart string `json:"pool_start" spec:"первый адрес DHCP в подсети IPv4"`
	PoolEnd   string `json:"pool_end" spec:"последний адрес DHCP включительно, без адреса маршрутизатора"`
	DHCP      *DHCP  `json:"dhcp,omitempty" spec:"явные параметры сервера"`
}
type DHCP struct {
	Enabled      bool      `json:"enabled" spec:"false выключает, параметры остаются"`
	LeaseSeconds int       `json:"lease_seconds" spec:"120–604800 секунд"`
	Gateway      *string   `json:"gateway,omitempty" spec:"шлюз IPv4 вне пула, пустая строка означает адрес LAN"`
	DNS          *[]string `json:"dns,omitempty" spec:"0–3 различных IPv4, в порядке приоритета"`
	Domain       *string   `json:"domain,omitempty" spec:"0–253 байта, метки DNS, пустая строка выключает объявление домена"`
	NTP          *[]string `json:"ntp,omitempty" spec:"0–3 различных IPv4, в порядке приоритета"`
}
type Proxy struct {
	Subscription string `json:"subscription_ref" spec:"только proxy-subscription, не адрес и не ключ"`
}

// Only collections permit deletion. Neither an omitted field nor an empty
// merge authorizes pruning. Upserts and removals share one ID namespace.
type Collection[T any] struct {
	Mode        string    `json:"mode" spec:"merge либо replace"`
	Destructive *bool     `json:"destructive,omitempty" spec:"true требуется именно при replace или непустом delete"`
	Items       []T       `json:"items" spec:"массив объектов, лимит раздела"`
	Delete      *[]string `json:"delete,omitempty" spec:"множество id, только merge, лимит раздела"`
}
type Device struct {
	ID      string `json:"id" spec:"устойчивый ID"`
	Zone    string `json:"zone" spec:"1–15 латинских букв, цифр, точек, дефисов и подчёркиваний"`
	MAC     string `json:"mac" spec:"канонический MAC клиента"`
	Name    string `json:"name" spec:"0–64 символа, без управляющих"`
	Comment string `json:"comment" spec:"0–512 символов, без управляющих"`
	Offline int    `json:"offline_after_minutes" spec:"0–10080 минут, 0 выключает оценку"`
}
type Rule struct {
	ID          string  `json:"id" spec:"устойчивый ID"`
	Source      string  `json:"source_zone" spec:"lan или vlan-2…vlan-4094"`
	Destination string  `json:"destination_zone" spec:"wan или другая внутренняя зона, IPv6 только lan → wan"`
	Family      string  `json:"family" spec:"ipv4 или ipv6"`
	SourceCIDR  *string `json:"source_cidr,omitempty" spec:"префикс выбранного семейства"`
	TargetCIDR  *string `json:"destination_cidr,omitempty" spec:"префикс выбранного семейства"`
	SourceMAC   *string `json:"source_mac,omitempty" spec:"MAC клиента"`
	Protocol    string  `json:"protocol" spec:"tcp, udp, icmp либо any"`
	FirstPort   uint16  `json:"first_port" spec:"1–65535 для tcp и udp, иначе 0"`
	LastPort    uint16  `json:"last_port" spec:"не меньше first_port, иначе 0 для icmp и any"`
	Action      string  `json:"action" spec:"allow либо drop"`
	Enabled     bool    `json:"enabled" spec:"false сохраняет выключенное правило"`
	Comment     *string `json:"comment,omitempty" spec:"0–160 байт без управляющих символов"`
}

func Empty() Document { return Document{Format: Format, Schema: Schema} }

var objectID = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,63}$")

func checkCollection[T any](c *Collection[T], max int, path string, id func(T) string) error {
	if c.Mode != "merge" && c.Mode != "replace" {
		return issue(path+".mode", "invalid_mode")
	}
	if c.Items == nil || len(c.Items) > max || len(value(c.Delete)) > max {
		return issue(path, "collection_limit")
	}
	if c.Mode == "replace" && c.Delete != nil {
		return issue(path+".delete", "invalid_removal")
	}
	if value(c.Destructive) != (c.Mode == "replace" || len(value(c.Delete)) != 0) {
		return issue(path+".destructive", "explicit_intent_required")
	}
	seen := map[string]bool{}
	add := func(key string) error {
		if !objectID.MatchString(key) {
			return issue(path, "invalid_id")
		}
		if seen[key] {
			return issue(path, "duplicate_id")
		}
		seen[key] = true
		return nil
	}
	for _, item := range c.Items {
		if err := add(id(item)); err != nil {
			return err
		}
	}
	for _, key := range value(c.Delete) {
		if err := add(key); err != nil {
			return err
		}
	}
	return nil
}

func value[T any](p *T) T {
	if p != nil {
		return *p
	}
	var zero T
	return zero
}

func (d Document) Validate() error {
	if d.Format != Format {
		return issue("format", "foreign_format")
	}
	if d.Schema != Schema {
		return issue("schema", "unsupported_schema")
	}
	if w := d.Sections.WAN; w != nil {
		if w.Port != "wan" {
			return issue("sections.wan.port_ref", "invalid_role")
		}
		if w.Mode != "static" && w.Static != nil || w.Mode != "pppoe" && w.Credentials != nil {
			return issue("sections.wan", "conflicting_mode")
		}
		switch w.Mode {
		case "dhcp":
		case "static":
			if w.Static == nil || network.ValidateStaticWAN(network.StaticWANConfig{Address: w.Static.Address, Gateway: w.Static.Gateway, DNS: w.Static.DNS}) != nil {
				return issue("sections.wan.static", "invalid_static")
			}
		case "pppoe":
			if value(w.Credentials) != "pppoe-credentials" {
				return issue("sections.wan.credentials_ref", "invalid_secret_reference")
			}
		default:
			return issue("sections.wan.mode", "invalid_mode")
		}
	}
	if l := d.Sections.LAN; l != nil {
		if l.Port != "lan" || l.Uplink != "wan" {
			return issue("sections.lan", "invalid_role")
		}
		cfg := l.config()
		if network.ValidateLAN(cfg) != nil {
			return issue("sections.lan", "invalid_lan")
		}
	}
	if p := d.Sections.Proxy; p != nil && p.Subscription != "proxy-subscription" {
		return issue("sections.proxy.subscription_ref", "invalid_secret_reference")
	}
	if c := d.Sections.Devices; c != nil {
		if err := checkCollection(c, 2048, "sections.devices", func(v Device) string { return v.ID }); err != nil {
			return err
		}
		rows := make([]devices.ArchivedProfile, 0, len(c.Items))
		for _, v := range c.Items {
			rows = append(rows, devices.ArchivedProfile{Key: devices.Key{Zone: v.Zone, MAC: v.MAC}, Settings: devices.Settings{Name: v.Name, Comment: v.Comment, OfflineAfterMinutes: v.Offline}})
		}
		data, err := json.Marshal(rows)
		if err != nil {
			return issue("sections.devices", "invalid_device")
		}
		if _, err = devices.ReadProfiles(string(data)); err != nil {
			return issue("sections.devices", "invalid_device")
		}
	}
	if c := d.Sections.Rules; c != nil {
		if err := checkCollection(c, 32, "sections.rules", func(r Rule) string { return r.ID }); err != nil {
			return err
		}
		rows := make([]network.PolicyRule, 0, len(c.Items))
		for _, r := range c.Items {
			rows = append(rows, r.policy())
		}
		// The wire validator checks the spelling (not the value) of a revision.
		// This sentinel is confined to the syntax check and never leaves this call.
		if network.ValidateFirewallPolicyRequest(network.FirewallRules{Policy: rows, Revision: strings.Repeat("0", 64)}) != nil {
			return issue("sections.rules", "invalid_rule")
		}
	}
	if s := d.Sections.Services; s != nil {
		if err := s.validate(d.Sections.Proxy != nil); err != nil {
			return err
		}
	}
	return d.validateNetwork()
}

// Canonicalize sets on a private copy. Policy and server order are significant.
func sortedCollection[T any](in *Collection[T]) *Collection[T] {
	if in == nil {
		return nil
	}
	out := *in
	out.Items = slices.Clone(in.Items)
	if in.Delete != nil {
		ids := slices.Clone(*in.Delete)
		slices.Sort(ids)
		out.Delete = &ids
	}
	return &out
}

func (d Document) Canonical() Document {
	d.Sections.Services = d.Sections.Services.canonical()
	d.Sections.Devices = sortedCollection(d.Sections.Devices)
	if c := d.Sections.Devices; c != nil {
		slices.SortFunc(c.Items, func(a, b Device) int { return strings.Compare(a.ID, b.ID) })
	}
	d.Sections.Rules = sortedCollection(d.Sections.Rules)
	if n := d.Sections.Network; n != nil {
		clone := *n
		clone.Reservations = *sortedCollection(&n.Reservations)
		slices.SortFunc(clone.Reservations.Items, func(a, b Reservation) int { return strings.Compare(a.ID, b.ID) })
		d.Sections.Network = &clone
	}
	return d
}
