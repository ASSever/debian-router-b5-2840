package network

import (
	"errors"
	"net/netip"
	"testing"
)

func TestLANSegmentPlan(t *testing.T) {
	first := LANSegmentDraft{ID: legacyLANSegmentID, CIDR: "192.0.2.0/24", L2: "enp2s0", Active: true}
	second := LANSegmentDraft{ID: "guest", CIDR: "198.51.100.0/24", L2: "enp2s0", Active: true}
	overlap := second
	overlap.CIDR = "192.0.2.128/25"
	dangling := first
	dangling.L2 = "missing"
	upstreamOverlap := second
	upstreamOverlap.CIDR = "203.0.113.0/24"
	current := &LANSegment{LANSegmentDraft: first, Dependencies: []LANSegmentDependency{{"reservations", 1}}}
	upstream := []upstreamPrefix{{"enp1s0", netip.MustParsePrefix("203.0.113.0/24")}}
	for _, tt := range []struct {
		name   string
		drafts []LANSegmentDraft
		want   error
	}{
		{"existing", []LANSegmentDraft{first}, nil},
		{"overlap", []LANSegmentDraft{first, overlap}, ErrLANSegmentOverlap},
		{"dangling L2", []LANSegmentDraft{dangling}, ErrLANSegmentReference},
		{"dangling reservation", []LANSegmentDraft{}, ErrLANSegmentReference},
		{"second active", []LANSegmentDraft{first, second}, ErrLANSegmentActiveLimit},
		{"WAN overlap", []LANSegmentDraft{first, upstreamOverlap}, ErrLANSegmentOverlap},
	} {
		t.Run(tt.name, func(t *testing.T) {
			plan := LANSegmentPlan{Segments: tt.drafts}
			err := ValidateLANSegmentDraft(plan)
			if err == nil {
				err = validateLANSegmentReferences(plan, "enp2s0", current, upstream)
			}
			if !errors.Is(err, tt.want) {
				t.Fatalf("plan error = %v, want %v", err, tt.want)
			}
		})
	}
}
