package network

import "testing"

func TestPairDefault(t *testing.T) {
	const live = `{"dst":"default","gateway":"192.0.2.1","dev":"b5pairwg","flags":[]}`
	const stop = `{"type":"unreachable","dst":"default","metric":32767,"flags":[]}`
	const dead = `{"dst":"default","gateway":"192.0.2.1","dev":"b5pairwg","flags":["linkdown"]}`
	for _, tc := range []struct {
		raw          string
		policy, want bool
	}{
		{"[" + live + "]", false, true},
		{"[" + live + "]", true, false},
		{"[" + stop + "," + live + "]", true, true},
		{"[" + stop + "," + live + "," + live + "]", true, false},
		{"[" + stop + "," + dead + "]", true, false},
		{"[" + stop + "]", true, false},
		{`[{"dst":"default","gateway":"192.0.2.1","dev":"wrong"}]`, false, false},
		{"bad", false, false},
	} {
		if pairDefault(tc.raw, "b5pairwg", tc.policy) != tc.want {
			t.Fatal(tc.raw)
		}
	}
}
