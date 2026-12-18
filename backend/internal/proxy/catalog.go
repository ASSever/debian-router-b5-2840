package proxy

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

var ErrServerInUse = errors.New("server_in_use")
var sourceName = regexp.MustCompile("^[\\p{L}\\p{N} _.-]{1,48}$")

// The existing numeric member wire format is preserved for the agent and
// recovery. Catalog IDs occupy a disjoint space above every possible input
// line and remain exactly representable in JavaScript. Only Row.Line is a
// display position. Server.Line is the agent's member key.
func memberID(seed string) int {
	sum := sha256.Sum256([]byte(seed))
	return int(binary.BigEndian.Uint64(sum[:])>>16) | (1 << 48)
}

// LoadCatalog translates the legacy revision in memory. A GET never rewrites
// the private file or changes the running generation.
func LoadCatalog(dir string) (Subscription, error) {
	data, err := os.ReadFile(filepath.Join(dir, stateFile))
	if errors.Is(err, os.ErrNotExist) {
		return Subscription{Report: Report{Rows: []Row{}}}, nil
	}
	var s Subscription
	if err != nil {
		return s, err
	}
	if err = json.Unmarshal(data, &s); err != nil {
		return s, err
	}
	if len(s.Report.Sources) > 0 || len(s.Servers) == 0 {
		return s, nil
	}
	rev := s.Report.ID
	if rev == "" {
		return Subscription{}, ErrSubscriptionChanged
	}
	s.LegacyRevision = rev
	s.LegacyIDs = make(map[int]int)
	source := Source{ID: rev, Name: "Imported"}
	s.Report.Sources = []Source{source}
	for i, server := range s.Servers {
		id := memberID(fmt.Sprintf("%s/%d", rev, server.Line))
		s.LegacyIDs[server.Line] = id
		s.Servers[i].Line = id
	}
	for i, row := range s.Report.Rows {
		s.Report.Rows[i].SourceID = source.ID
		s.Report.Rows[i].ServerID = s.LegacyIDs[row.Line]
	}
	return s, nil
}

// BindProfile rebases only known references. A stale legacy number must
// never silently select the server currently occupying that position.
func (s Subscription) BindProfile(p Profile) (Profile, error) {
	known := map[int]bool{}
	for _, server := range s.Servers {
		known[server.Line] = true
	}
	resolve := func(id int) int {
		if p.SubscriptionID == s.LegacyRevision && s.LegacyIDs[id] != 0 {
			return s.LegacyIDs[id]
		}
		return id
	}
	p.Groups = slices.Clone(p.Groups)
	for i, g := range p.Groups {
		g.Members = slices.Clone(g.Members)
		for j, n := range g.Members {
			id := resolve(n)
			if !known[id] {
				return Profile{}, ErrSubscriptionChanged
			}
			g.Members[j] = id
		}
		g.Selected = resolve(g.Selected)
		if !slices.Contains(g.Members, g.Selected) {
			return Profile{}, ErrSubscriptionChanged
		}
		p.Groups[i] = g
	}
	if len(p.Groups) > 0 {
		p.SubscriptionID = s.Report.ID
	}
	return p, nil
}

func sameServer(a, b Server) bool {
	return a.Protocol == b.Protocol && strings.EqualFold(a.Host, b.Host) && a.Port == b.Port && a.Credential == b.Credential && maps.Equal(a.Options, b.Options)
}

// EditSource builds a detached candidate. Each occurrence of a duplicate
// matches at most one old ID from the same source. Changed credentials or
// transport settings produce a new identity and never inherit a selection.
func (s Subscription) EditSource(id, name string, in *Subscription, active Profile) (Subscription, error) {
	name = strings.TrimSpace(name)
	if name != "" && !sourceName.MatchString(name) {
		return Subscription{}, ErrInvalidSubscription
	}
	idx := slices.IndexFunc(s.Report.Sources, func(src Source) bool { return src.ID == id })
	out := s
	out.Report = Report{ID: rand.Text(), Rows: []Row{}, Sources: slices.Clone(s.Report.Sources)}
	out.Servers = nil
	out.Feeds = maps.Clone(s.Feeds)
	delete(out.Feeds, id)
	if id == "" {
		if in == nil || len(out.Report.Sources) >= 16 {
			return Subscription{}, ErrInvalidSubscription
		}
		id = rand.Text()
		if name == "" {
			name = "Imported"
		}
		out.Report.Sources = append(out.Report.Sources, Source{ID: id, Name: name})
	} else if idx < 0 {
		return Subscription{}, ErrSubscriptionChanged
	} else if in == nil {
		out.Report.Sources = slices.Delete(out.Report.Sources, idx, idx+1)
	} else {
		if name == "" {
			name = out.Report.Sources[idx].Name
		}
		out.Report.Sources[idx] = Source{ID: id, Name: name}
	}
	old := map[int]bool{}
	used := map[int]bool{}
	for _, row := range s.Report.Rows {
		if row.SourceID == id {
			old[row.ServerID] = true
		} else {
			out.Report.Rows = append(out.Report.Rows, row)
		}
	}
	var pool []Server
	for _, srv := range s.Servers {
		used[srv.Line] = true
		if old[srv.Line] {
			pool = append(pool, srv)
		} else {
			out.Servers = append(out.Servers, srv)
		}
	}
	if in != nil {
		if len(in.Servers) == 0 {
			return Subscription{}, ErrInvalidSubscription
		}
		ids := map[int]int{}
		for _, srv := range in.Servers {
			pos := srv.Line
			match := slices.IndexFunc(pool, func(v Server) bool { return sameServer(srv, v) })
			if match >= 0 {
				srv.Line = pool[match].Line
				pool = slices.Delete(pool, match, match+1)
			} else {
				for {
					srv.Line = memberID(rand.Text())
					if !used[srv.Line] {
						break
					}
				}
			}
			used[srv.Line] = true
			ids[pos] = srv.Line
			out.Servers = append(out.Servers, srv)
		}
		for _, row := range in.Report.Rows {
			row.SourceID = id
			row.ServerID = ids[row.Line]
			out.Report.Rows = append(out.Report.Rows, row)
		}
	}
	if len(out.Report.Rows) > maxEntries {
		return Subscription{}, ErrSubscriptionTooLarge
	}
	out.Report.Imported = len(out.Servers)
	out.Report.Rejected = len(out.Report.Rows) - len(out.Servers)
	if _, err := out.BindProfile(active); err != nil {
		return Subscription{}, ErrServerInUse
	}
	return out, nil
}

// DeleteServer addresses one duplicate explicitly rather than rematching
// identical endpoints. Removing the last valid row also removes the source.
func (s Subscription) DeleteServer(source string, member int, active Profile) (Subscription, error) {
	owns := false
	remaining := 0
	for _, row := range s.Report.Rows {
		if row.SourceID == source && row.ServerID > 0 {
			if row.ServerID == member {
				owns = true
			} else {
				remaining++
			}
		}
	}
	if !owns {
		return Subscription{}, ErrSubscriptionChanged
	}
	if remaining == 0 {
		return s.EditSource(source, "", nil, active)
	}
	out := s
	out.Report.ID = rand.Text()
	out.Report.Imported--
	out.Report.Rows = slices.DeleteFunc(slices.Clone(s.Report.Rows), func(r Row) bool { return r.ServerID == member })
	out.Servers = slices.DeleteFunc(slices.Clone(s.Servers), func(v Server) bool { return v.Line == member })
	if _, err := out.BindProfile(active); err != nil {
		return Subscription{}, ErrServerInUse
	}
	return out, nil
}
