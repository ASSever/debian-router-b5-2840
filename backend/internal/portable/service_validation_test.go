package portable

import (
	"bytes"
	"slices"
	"testing"
)

func TestServiceReferences(t *testing.T) {
	body := fixture(t, "full-v1")
	doc, err := Decode(body)
	if err != nil {
		t.Fatal(err)
	}
	s := doc.Sections.Services
	slices.Reverse(s.Units)
	slices.Reverse(s.Dependencies)
	slices.Reverse(s.DDNS)
	slices.Reverse(s.MQTT)
	data, err := Encode(doc)
	if err != nil || !bytes.Equal(body, data) {
		t.Fatal("non-canonical service sets", err)
	}
	for _, change := range []func(*Services){
		func(s *Services) { s.Dependencies = s.Dependencies[1:] },
		func(s *Services) { s.Units[0].ID = "unknown" },
		func(s *Services) { s.Schedule.Recipient = "private-marker" },
		func(s *Services) { s.DDNS[1].Account = "https://invalid.test" },
		func(s *Services) { s.MQTT[1].Protocol = "http" },
		func(s *Services) { s.Transport.Routing.Groups[0].Selected = 99 },
		func(s *Services) { s.Recovery.Group = "missing" },
		func(s *Services) { s.VPN.Server.Account = "key" },
		func(s *Services) { s.SQM.Mode = "private-marker" },
		func(s *Services) { s.WiFi.Channel = 0 },
		func(s *Services) { s.Monitoring[0].Targets[0].Address = "https://invalid.test" },
	} {
		fresh, err := Decode(body)
		if err != nil {
			t.Fatal(err)
		}
		change(fresh.Sections.Services)
		if data, err = Encode(fresh); err == nil || data != nil {
			t.Fatal("invalid reference or setting accepted")
		}
	}
}
