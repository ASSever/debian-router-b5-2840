package network

import (
	"encoding/json"
	"maps"
	"strings"
)

// Compare the structure of the project table, not a byte dump containing
// volatile handles and counters. A structural match is not a packet test
// and is deliberately not labelled as full rule equivalence.
func observedChains(rendered, live []byte) bool {
	return observedPolicy(rendered, live, true, false)
}

func observedPolicy(rendered, live []byte, edge, routerOnly bool) bool {
	var table struct {
		Objects []struct {
			Chain *struct {
				Name string
				Hook string
			} `json:"chain"`
			Rule *struct {
				Chain string
				Expr  []map[string]json.RawMessage
			} `json:"rule"`
		} `json:"nftables"`
	}
	if json.Unmarshal(live, &table) != nil {
		return false
	}
	want, got := map[string]int{}, map[string]int{}
	chain := ""
	for line := range strings.SplitSeq(string(rendered), "\n") {
		line = strings.TrimSpace(line)
		if name, ok := strings.CutPrefix(line, "chain "); ok {
			chain, _, _ = strings.Cut(name, " ")
			want[chain] = 0
		} else if line == "}" {
			chain = ""
		} else if chain != "" && line != "" && !strings.HasPrefix(line, "type ") {
			want[chain]++
		}
	}
	hooks := map[string]string{}
	masquerade := false
	for _, item := range table.Objects {
		if c := item.Chain; c != nil {
			got[c.Name] = 0
			hooks[c.Name] = c.Hook
		}
		if r := item.Rule; r != nil {
			got[r.Chain]++
			if r.Chain == "postrouting" {
				for _, expr := range r.Expr {
					if _, ok := expr["masquerade"]; ok {
						masquerade = true
					}
				}
			}
		}
	}
	if hooks["input"] != "input" || !maps.Equal(want, got) {
		return false
	}
	if !edge {
		return !routerOnly || hooks["forward"] == "forward"
	}
	return hooks["forward"] == "forward" && hooks["postrouting"] == "postrouting" && masquerade
}
