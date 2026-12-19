package sqm

import (
	"strings"
	"testing"
)

func TestSQMLimits(t *testing.T) {
	for _, mode := range []string{"cake", "fq_codel"} {
		p := Profile{Mode: mode, Up: 256, Down: 2500000, Overhead: 128}
		if !(Change{Revision: strings.Repeat("a", 64), Profile: &p}).Valid() {
			t.Fatal(mode)
		}
		for _, bad := range []Profile{{Mode: "sh", Up: 512, Down: 512}, {Mode: mode, Up: 0, Down: 512}, {Mode: mode, Up: 500, Down: 2500001}, {Mode: mode, Up: 500, Down: 500, Overhead: 129}} {
			if bad.Valid() {
				t.Fatal(bad)
			}
		}
	}
}
