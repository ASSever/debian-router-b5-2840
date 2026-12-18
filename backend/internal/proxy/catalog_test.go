package proxy

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestCatalogMigrationAndIsolation(t *testing.T) {
	dir := t.TempDir()
	const a = "hysteria2://synthetic-a@a.example"
	const b = "hysteria2://synthetic-b@b.example"
	parse := func(input string) *Subscription {
		s, err := Parse(input)
		if err != nil {
			t.Fatal(err)
		}
		return &s
	}
	old := parse(a + "\n" + b)
	old.Report.ID = "legacy"
	if err := Save(dir, *old); err != nil {
		t.Fatal(err)
	}
	s, err := LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	active := Profile{Default: "group:g", Groups: []Group{{Name: "g", Members: []int{1, 2}, Selected: 2}}, SubscriptionID: "legacy"}
	bound, err := s.BindProfile(active)
	if err != nil || bound.Groups[0].Selected <= maxEntries || active.Groups[0].Selected != 2 {
		t.Fatal("bad legacy binding")
	}
	if _, err := s.BindProfile(Profile{SubscriptionID: "unrelated", Groups: active.Groups}); !errors.Is(err, ErrSubscriptionChanged) {
		t.Fatal("stale legacy number accepted")
	}
	source := s.Report.Sources[0].ID
	reordered, err := s.EditSource(source, "same", parse(b+"\n"+a), active)
	if err != nil || reordered.Report.Rows[0].ServerID != bound.Groups[0].Selected {
		t.Fatal("identity changed on reorder", err)
	}
	both, err := reordered.EditSource("", "same", parse(b+"\n"+b), active)
	if err != nil || len(both.Report.Sources) != 2 || both.Report.Sources[0].ID == both.Report.Sources[1].ID || both.Servers[2].Line == both.Servers[3].Line {
		t.Fatal("source isolation", err)
	}
	if _, err := both.EditSource(source, "", nil, active); !errors.Is(err, ErrServerInUse) {
		t.Fatal("deleted used source")
	}
	if _, err := both.DeleteServer(source, bound.Groups[0].Selected, active); !errors.Is(err, ErrServerInUse) {
		t.Fatal("deleted selected member")
	}
	rotated := parse(a + "\n" + "hysteria2://rotated@b.example")
	if _, err := both.EditSource(source, "", rotated, active); !errors.Is(err, ErrServerInUse) {
		t.Fatal("used credential replaced")
	}
	updated, err := both.EditSource(source, "", rotated, Profile{})
	if err != nil || updated.Servers[3].Line == bound.Groups[0].Selected {
		t.Fatal("rotated credential reused ID")
	}
	if err := Save(dir, both); err != nil {
		t.Fatal(err)
	}
	current, err := both.BindProfile(active)
	if err != nil {
		t.Fatal(err)
	}
	change, err := PrepareProfile(dir, current)
	if err != nil || change.Servers[1].Credential != "synthetic-b" {
		t.Fatal("wrong endpoint after reload", err)
	}
	safe, _ := json.Marshal(both.Report)
	if strings.Contains(string(safe), "synthetic") || strings.Contains(string(safe), "example") {
		t.Fatal("unsafe report")
	}
}
