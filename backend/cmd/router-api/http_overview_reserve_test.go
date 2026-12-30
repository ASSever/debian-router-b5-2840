package main

import (
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"testing"
	"time"
)

func TestOverviewReserveFreshness(t *testing.T) {
	at := time.Now()
	st := network.ReserveState{Order: []int{1, 2}, Live: []int{1, 2}, Now: 25000, Probed: 19000, Applied: 2}
	st.Decision.Selected = "s2"
	st.Decision.FreshUntil = 32000
	check := func(want string, age time.Duration) {
		t.Helper()
		got := reserveObservation(&st, at, at.Add(age))
		if got.State != want {
			t.Errorf("want %s, got %s", want, got.State)
		}
	}
	check("backup", 0)
	check("stale", 6*time.Second)
	st.Manual = 2
	st.Until = 26900
	check("backup", 500*time.Millisecond)
	check("stale", 2*time.Second)
	st.Manual = 0
	st.Probed = 10000
	check("stale", 0)
	st.Probed = 23000
	st.Live = []int{1}
	check("unavailable", 0)
	st.Applied = 1
	check("unavailable", 0)
	st.Decision.Selected = "s1"
	check("primary", 0)
	st.Applied = 0
	check("no_exit", 0)
	if reserveObservation(nil, at, at).State != "unavailable" {
		t.Fatal("offline owner")
	}
}
