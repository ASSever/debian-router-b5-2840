package configplan

import (
	"slices"
	"testing"
)

func TestPreparationOrder(t *testing.T) {
	diff := func(owner string, required ...string) Difference {
		return Difference{Impact: Impact{Owner: owner, Requires: required}}
	}
	rows := []Difference{diff("dns", "lan"), diff("lan", "ports"), diff("lan", "wan", "ports"), diff("wan", "provider")}
	available := map[string]bool{"ports": true, "provider": true}
	for i := 0; i < 2; i++ {
		c := Comparison{Rows: rows}
		got, err := c.PreparationOrder(available)
		if err != nil || !slices.Equal(got, []string{"wan", "lan", "dns"}) {
			t.Fatal(got, err)
		}
		if _, err = c.PreparationOrder(nil); err == nil {
			t.Fatal("missing prerequisite")
		}
		slices.Reverse(rows)
	}
	for _, bad := range []Difference{diff(""), diff("wan", "wan"), diff("wan", "dns"), diff("provider", "lan")} {
		c := Comparison{Rows: append(slices.Clone(rows), bad)}
		if _, err := c.PreparationOrder(available); err == nil {
			t.Fatal("invalid graph admitted", bad)
		}
	}
}
