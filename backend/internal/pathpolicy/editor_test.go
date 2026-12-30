package pathpolicy

import (
	"errors"
	"strings"
	"testing"
)

func editExample() Snapshot {
	s := grouped()
	s.Forwarding = true
	s.Sources.Groups = []SourceGroup{}
	s.Rules = []Rule{}
	s.Profiles = []Profile{{ID: "direct", Kind: Direct, Ready: true, IPv6: true}, {ID: "block", Kind: Block, Ready: true, IPv6: true}}
	s.DNS = &DNSContext{"managed", true, []DNSReply{}, []string{"198.51.100.2"}}
	return s
}

func TestEditGeneration(t *testing.T) {
	if _, err := openEditor(editExample(), 106); err == nil {
		t.Fatal("old observer")
	}
	e, err := openEditor(editExample(), 100)
	if err != nil {
		t.Fatal(err)
	}
	p := EditorPolicy{[]SourceGroup{{"both", "Both", []string{alice, bob}}}, []string{"plain"}, []EditorRule{
		{"all", "group:both", "*", "any", "plain"},
		{"single", "device:" + alice, "*", "tcp", "block"},
	}}
	r := EditRequest{Mode: "review", Revision: e.state.Revision, Policy: &p}
	st, err := e.execute(r, 100, nil)
	if err != nil || st.Forecast[0].Rule != "single" || len(st.Forecast[0].Matches) != 2 || !st.Shared || st.Receipt == "" || len(st.Policy.Rules) != 0 {
		t.Fatal("review", err)
	}
	r.Mode, r.Receipt, r.Confirm = "apply", st.Receipt, true
	if _, err = e.execute(r, 101, nil); err != ErrEditConflict {
		t.Fatal("missing confirmation")
	}
	r.Shared = true
	p.Rules[0].Protocol = "udp"
	if _, err = e.execute(r, 101, nil); err != ErrEditConflict {
		t.Fatal("modified copy")
	}
	p.Rules[0].Protocol = "any"
	if _, err = e.execute(r, 101, func(string) error { return errors.New("batch failed") }); err != ErrEditOffline || e.state.Generation != 0 {
		t.Fatal("not atomic")
	}
	done, err := e.execute(r, 101, func(batch string) error {
		if strings.Count(batch, "add element inet b5_editor allow4") != 3 || !strings.Contains(batch, "generation { 0 }") || !strings.Contains(batch, ". udp .") {
			t.Fatal("batch")
		}
		return nil
	})
	if err != nil || done.Generation != 1 || done.Revision == st.Revision || done.Deadline != 108 {
		t.Fatal("apply", err)
	}
	if got, err := e.execute(r, 102, nil); err != nil || got.Revision != done.Revision {
		t.Fatal("lost response")
	}
	r.Shared = false
	if _, err = e.execute(r, 102, nil); err != ErrEditConflict {
		t.Fatal("stale")
	}
	if _, err = e.project(EditorPolicy{p.Groups, []string{}, p.Rules}, 102); err == nil {
		t.Fatal("deleted profile")
	}
}
func TestEditPartialDNS(t *testing.T) {
	s := editExample()
	s.DNS.Replies = []DNSReply{reply(t, "service.example.test", 10)}
	s.DNS.Targets = append(s.DNS.Targets, "198.51.100.1")
	e, err := openEditor(s, 100)
	if err != nil {
		t.Fatal(err)
	}
	p := EditorPolicy{[]SourceGroup{}, []string{}, []EditorRule{{"r", "device:" + alice, "service.example.test", "any", "direct"}}}
	r := EditRequest{Mode: "review", Revision: e.state.Revision, Policy: &p}
	st, err := e.execute(r, 100, nil)
	if err != nil || st.Expires != 106 || st.Forecast[0].Reason != "unknown_destination" || st.Forecast[2].Path != Direct {
		t.Fatal("partial evidence", err)
	}
	e.base.DNS.Replies[0].Seen = 90
	r.Mode, r.Receipt, r.Confirm = "apply", st.Receipt, true
	if _, err = e.execute(r, 101, nil); err != ErrEditConflict {
		t.Fatal("changed admission")
	}
}

func TestEditDeviceReceipt(t *testing.T) {
	e, err := openEditor(editExample(), 100)
	if err != nil {
		t.Fatal(err)
	}
	p := EditorPolicy{[]SourceGroup{}, []string{}, []EditorRule{{"r", "device:" + alice, "*", "any", "block"}}}
	r := EditRequest{Focus: bob, Mode: "review", Revision: e.state.Revision, Policy: &p}
	st, err := e.execute(r, 100, nil)
	if err != nil || st.Receipt == "" {
		t.Fatal("card review", err)
	}
	r.Mode, r.Receipt, r.Confirm = "apply", st.Receipt, true
	commit := func(string) error { t.Fatal("unexpected write"); return nil }
	for _, other := range []string{"", alice, "not-a-device"} {
		r.Focus = other
		if _, err = e.execute(r, 101, commit); err != ErrEditConflict {
			t.Fatal("retargeted", err)
		}
	}
	r.Focus = bob
	e.base.Sources.Observations[1].IP = "192.0.2.12"
	if _, err = e.execute(r, 101, commit); err != ErrEditConflict {
		t.Fatal("address replaced", err)
	}
	e.base.Sources.Observations[1].IP = "192.0.2.11"
	if _, err = e.execute(r, 112, commit); err != ErrEditConflict {
		t.Fatal("lost observation")
	}
	if _, err = e.execute(r, 101, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
}

func TestEditBounds(t *testing.T) {
	for _, bad := range []string{`{"mode":"read","extra":0}`, `{"mode":"read","mode":"read"}`, `{"Mode":"read"}`, `{"mode":"apply"}`, `{"mode":"read","policy":null}`, strings.Repeat(" ", 32768) + `{"mode":"read"}`} {
		if _, err := DecodeEdit(strings.NewReader(bad), false); err == nil {
			t.Error("accepted invalid request")
		}
	}
	if _, err := DecodeEdit(strings.NewReader(`{"mode":"read"}`), true); err == nil {
		t.Fatal("verb")
	}
	e, err := openEditor(editExample(), 100)
	if err != nil {
		t.Fatal(err)
	}
	p := EditorPolicy{[]SourceGroup{}, []string{}, []EditorRule{{"r", "device:" + alice, "*", "any", "direct"}}}
	r := EditRequest{Mode: "review", Revision: e.state.Revision, Policy: &p}
	st, err := e.execute(r, 100, nil)
	if err != nil || st.Expires != 130 {
		t.Fatal("expires")
	}
	r.Mode, r.Receipt, r.Confirm = "apply", st.Receipt, true
	if _, err = e.execute(r, 130, nil); err != ErrEditExpired {
		t.Fatal("stale ticket")
	}
	for _, rule := range []EditorRule{{"id", "device:red/02:00:00:00:00:01", "*", "any", "direct"}, {"id", "group:x", "*", "any", "direct"}, {"id", "device:" + alice, "example.net", "any", "direct"}, {"id", "device:" + alice, "*", "any", "vpn"}, {"id", "device:" + alice, "*", "icmp", "direct"}} {
		p.Rules[0] = rule
		if _, err = e.project(p, 102); err == nil {
			t.Error("accepted invalid rule")
		}
	}
}
