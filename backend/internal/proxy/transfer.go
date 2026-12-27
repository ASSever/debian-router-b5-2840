package proxy

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
)

// CatalogReference contains no private URLs, credentials or opaque transport
// extensions. IDs are local catalog IDs, never locators in a credential store.
type CatalogReference struct {
	ID             string            `json:"id"`
	Sources        []Source          `json:"sources,omitempty"`
	Servers        []ServerReference `json:"servers"`
	LegacyRevision string            `json:"legacy_revision,omitempty"`
	LegacyIDs      map[int]int       `json:"legacy_ids,omitempty"`
}
type ServerReference struct {
	ID       int               `json:"id"`
	Protocol string            `json:"protocol"`
	Host     string            `json:"host"`
	Port     uint16            `json:"port"`
	Options  map[string]string `json:"options,omitempty"`
}

func (s Subscription) Reference() (CatalogReference, error) {
	ref := CatalogReference{ID: s.Report.ID, LegacyIDs: s.LegacyIDs, LegacyRevision: s.LegacyRevision, Sources: slices.Clone(s.Report.Sources), Servers: []ServerReference{}}
	if ref.ID == "" || len(s.Servers) > 4096 {
		return CatalogReference{}, ErrInvalidSubscription
	}
	for i, src := range ref.Sources {
		ref.Sources[i] = Source{ID: src.ID, Name: src.Name, Internal: src.Internal, Managed: src.Managed, Interval: src.Interval}
	}
	for _, server := range s.Servers {
		options := map[string]string{}
		for k, v := range server.Options {
			switch k {
			case "sni", "alpn", "type", "security", "encryption", "flow", "fp", "insecure", "obfs":
				options[k] = v
			}
		}
		ref.Servers = append(ref.Servers, ServerReference{server.Line, server.Protocol, server.Host, server.Port, options})
	}
	if !ref.Valid(nil) {
		return CatalogReference{}, ErrInvalidSubscription
	}
	return ref, nil
}

func (r CatalogReference) Valid(profile *Profile) bool {
	if r.ID == "" || r.Servers == nil {
		return false
	}
	s := Subscription{Report: Report{ID: r.ID}, LegacyIDs: r.LegacyIDs, LegacyRevision: r.LegacyRevision}
	seen := map[string]bool{}
	for _, src := range r.Sources {
		if src.ID == "" || seen[src.ID] || src.Failure != "" || src.Last != 0 || src.Next != 0 || src.Failures != 0 {
			return false
		}
		seen[src.ID] = true
	}
	ids := map[int]bool{}
	for _, server := range r.Servers {
		if server.ID < 1 || ids[server.ID] || !validHost(server.Host) || server.Port == 0 || !oneOf(server.Protocol, "vless", "hysteria2") {
			return false
		}
		ids[server.ID] = true
		q := url.Values{}
		for k, v := range server.Options {
			q.Set(k, v)
			if k == "obfs-password" || k == "fm" || !knownOption(server.Protocol, k) {
				return false
			}
		}
		if q.Get("obfs") != "" {
			q.Set("obfs-password", "excluded")
		}
		if _, _, issue := parseOptions(server.Protocol, q.Encode()); issue != "" {
			return false
		}
		s.Servers = append(s.Servers, Server{Line: server.ID})
	}
	if profile != nil {
		if _, err := s.BindProfile(*profile); err != nil {
			return false
		}
	}
	return true
}

// Only the selected, current catalog is recoverable. Validate locally without
// fetching a URL or asking a provider whether any credential still works.
func TransferCatalog(raw []byte) (Subscription, error) {
	var s Subscription
	if json.Unmarshal(raw, &s) != nil {
		return Subscription{}, ErrInvalidSubscription
	}
	if _, err := s.Reference(); err != nil {
		return Subscription{}, err
	}
	for _, srv := range s.Servers {
		if srv.Credential == "" || srv.Protocol == "vless" && !uuidPattern.MatchString(srv.Credential) {
			return Subscription{}, ErrInvalidSubscription
		}
		q := url.Values{}
		for k, v := range srv.Options {
			q.Set(k, v)
		}
		if _, _, issue := parseOptions(srv.Protocol, q.Encode()); issue != "" {
			return Subscription{}, ErrInvalidSubscription
		}
	}
	known := map[string]bool{}
	for _, src := range s.Report.Sources {
		if src.ID == "" || known[src.ID] || src.Managed != (s.Feeds[src.ID] != "") {
			return Subscription{}, ErrInvalidSubscription
		}
		known[src.ID] = true
	}
	for id, feed := range s.Feeds {
		u, err := url.Parse(feed)
		if !known[id] || err != nil || u.Hostname() == "" || u.User != nil || !strings.EqualFold(u.Scheme, "https") || u.Fragment != "" {
			return Subscription{}, ErrInvalidSubscription
		}
	}
	return s, nil
}
