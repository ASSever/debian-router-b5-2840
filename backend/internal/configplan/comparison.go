package configplan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/portable"
)

// A Difference describes a review, never a command. Values come exclusively
// from the public, validated document. Missing values are omitted, not null.
type Difference struct {
	Number int    `json:"number"`
	Action string `json:"action"`
	Path   string `json:"path"`
	Before any    `json:"before,omitempty"`
	After  any    `json:"after,omitempty"`
	Impact
}

type Comparison struct {
	Rows       []Difference `json:"rows"`
	Deletions  int          `json:"deletions"`
	NewAddress string       `json:"new_address,omitempty"`
}

type object = map[string]any

// Decode only the canonical wire shape, never owner structs, unknown fields
// or raw uploads. Go integers such as server IDs must stay exact.
func view(doc portable.Document) (object, error) {
	raw, err := json.Marshal(doc.Canonical().Sections)
	if err != nil {
		return nil, err
	}
	var obj object
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	err = dec.Decode(&obj)
	return obj, err
}

// Compare expects the result of Candidate.ValidateAgainst and the very same
// target. The order is for reviewing prerequisites first, not for execution.
func Compare(target, candidate portable.Document) (Comparison, error) {
	plan := Comparison{Rows: []Difference{}}
	before, err := view(target)
	if err != nil {
		return plan, err
	}
	after, err := view(candidate)
	if err != nil {
		return plan, err
	}
	for _, key := range []string{"wan", "lan", "network", "devices", "rules", "proxy", "services"} {
		if next, ok := after[key]; ok {
			plan.diff("sections."+key, before[key], next)
		}
	}
	return plan, nil
}

func (p *Comparison) add(action, path string, before, after any) {
	row := Difference{len(p.Rows) + 1, action, path, before, after, impact(path)}
	if action == "delete" {
		p.Deletions++
		row.Risk = append(row.Risk, "removal")
	}
	if path == "sections.lan.address" {
		if address, ok := after.(string); ok {
			ip, _, _ := strings.Cut(address, "/")
			old, _, _ := strings.Cut(fmt.Sprint(before), "/")
			if ip != old {
				p.NewAddress = ip
				row.Risk = append(row.Risk, "new_address")
			}
		}
	}
	p.Rows = append(p.Rows, row)
}

func (p *Comparison) diff(path string, before, after any) {
	if reflect.DeepEqual(before, after) {
		return
	}
	switch path {
	case "sections.devices", "sections.rules", "sections.network.reservations":
		current, _ := before.(object)
		next := after.(object)
		old, _ := current["items"].([]any)
		remove, _ := next["delete"].([]any)
		p.named(path+".items", old, next["items"].([]any), next["mode"] == "merge", remove, path == "sections.rules")
		return
	}
	if next, ok := after.(object); ok {
		old, _ := before.(object)
		// Absent optional fields preserve the target. WAN mode selects the
		// active variant, so old credentials are never treated as deletions.
		for _, key := range slices.Sorted(maps.Keys(next)) {
			p.diff(path+"."+key, old[key], next[key])
		}
		return
	}
	if next, ok := after.([]any); ok {
		old, _ := before.([]any)
		if namedList(old, next) {
			// The schema canonicalizes sets by ID. Other service lists (sources,
			// groups, peers, probes) also retain their declared order.
			ordered := strings.HasSuffix(path, ".targets") || strings.HasSuffix(path, ".sources") || strings.HasSuffix(path, ".groups") || strings.HasSuffix(path, ".peers")
			p.named(path, old, next, false, nil, ordered)
			return
		}
		if permutation(old, next) {
			p.add("reorder", path, before, after)
			return
		}
	}
	action := "change"
	if before == nil {
		action = "create"
	}
	p.add(action, path, before, after)
}

func namedList(old, next []any) bool {
	if len(old)+len(next) == 0 {
		return false
	}
	for _, list := range [][]any{old, next} {
		for _, item := range list {
			obj, ok := item.(object)
			if !ok || obj["id"] == nil {
				return false
			}
		}
	}
	return true
}

func permutation(old, next []any) bool {
	if len(old) != len(next) || len(next) < 2 {
		return false
	}
	counts := map[string]int{}
	for _, v := range old {
		b, _ := json.Marshal(v)
		counts[string(b)]++
	}
	for _, v := range next {
		b, _ := json.Marshal(v)
		counts[string(b)]--
		if counts[string(b)] < 0 {
			return false
		}
	}
	return true
}

func indexItems(list []any) ([]string, map[string]object) {
	ids := make([]string, 0, len(list))
	byID := map[string]object{}
	for _, v := range list {
		item := v.(object)
		id := fmt.Sprint(item["id"])
		ids = append(ids, id)
		byID[id] = item
	}
	return ids, byID
}

// In merge, retain the positions of omitted items, fill the mentioned
// slots in candidate order and append any surplus. Deletion alone is not
// a reorder. Show the complete resulting order for non-tail insertions.
func (p *Comparison) named(path string, old, next []any, merge bool, remove []any, ordered bool) {
	oldIDs, current := indexItems(old)
	newIDs, wanted := indexItems(next)
	deleted := map[string]bool{}
	for _, v := range remove {
		deleted[v.(string)] = true
	}
	var baseline, final []string
	pending := newIDs
	for _, id := range oldIDs {
		if deleted[id] || !merge && wanted[id] == nil {
			p.add("delete", path+"["+id+"]", current[id], nil)
			continue
		}
		baseline = append(baseline, id)
		if wanted[id] == nil {
			final = append(final, id)
		} else {
			final = append(final, pending[0])
			pending = pending[1:]
		}
	}
	for _, id := range newIDs {
		key := path + "[" + id + "]"
		if current[id] == nil {
			baseline = append(baseline, id)
			p.add("create", key, nil, wanted[id])
		} else {
			p.diff(key, current[id], wanted[id])
		}
	}
	final = append(final, pending...)
	if ordered && !slices.Equal(baseline, final) {
		p.add("reorder", path, oldIDs, final)
	}
}
