package metrics

import (
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestSingleCollectorAndReadOnlyHistory(t *testing.T) {
	dir := t.TempDir()
	if runtime.GOOS == "linux" {
		f, e := lockCollector(dir)
		if e != nil {
			t.Fatal(e)
		}
		if another, e := lockCollector(dir); e == nil {
			another.Close()
			t.Fatal("second writer")
		}
		f.Close()
	}
	path := filepath.Join(dir, "metrics.db")
	reader, e := Reader(path, filepath.Join(dir, "available"))
	if e != nil {
		t.Fatal(e)
	}
	defer reader.Close()
	ctx := t.Context()
	if _, e := reader.Recent(ctx, 1); e == nil {
		t.Fatal("created database")
	}
	db, e := Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	db.health = reader.health
	now := time.Now().UTC().Truncate(time.Millisecond)
	for _, delta := range []time.Duration{0, time.Millisecond, Interval} {
		if e := db.saveTick(ctx, Point{At: now.Add(delta)}); e != nil {
			t.Fatal(e)
		}
	}
	if db.saveTick(ctx, Point{At: now}) == nil {
		t.Fatal("clock regression")
	}
	if e := db.ready(true); e != nil || !reader.Available() {
		t.Fatal(e)
	}
	if points, e := reader.Recent(ctx, 60); e != nil || len(points) != 2 {
		t.Fatal(points, e)
	}
	if reader.Save(ctx, Point{At: now}) == nil {
		t.Fatal("writable reader")
	}
	if e := db.ready(false); e != nil || reader.Available() {
		t.Fatal(e)
	}
}

func TestCounterGeneration(t *testing.T) {
	if !continuous(time.Now().Add(-Interval), time.Now()) || continuous(time.Now(), time.Now().Add(-Interval)) {
		t.Fatal("clock")
	}
	before := &network.TrafficSnapshot{Interfaces: []network.InterfaceTraffic{{Name: "lo", Index: 1}}}
	info, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	linkGeneration(before, before, map[int]os.FileInfo{1: info})
	if before.Interfaces[0].Index != -1 {
		t.Fatal("reused ifindex")
	}
}
