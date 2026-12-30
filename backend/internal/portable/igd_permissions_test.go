package portable

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
)

func TestIGDPreviousPermissions(t *testing.T) {
	old, _, err := Applied(networkExample())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Encode(old)
	if err != nil {
		t.Fatal(err)
	}
	y, err := EncodeYAML(old)
	if err != nil {
		t.Fatal(err)
	}
	prev, err := DecodeYAML(y)
	if err != nil {
		t.Fatal(err)
	}
	again, err := Encode(prev)
	for _, field := range []string{
		"agent.contract.privilegedagent.Request.igd",
		"firewall.network.IGDPermissions.client_a",
		"firewall.network.IGDPermissions.client_b",
		"sections.network.edge.igd",
		"sections.network.edge.igd.client_a",
		"sections.network.edge.igd.client_b",
	} {
		if err != nil || !bytes.Equal(raw, again) || bytes.Contains(raw, []byte(`"igd"`)) || prev.Sections.Network.Edge.IGD != nil {
			t.Fatal(field)
		}
	}
	c := networkExample()
	c.IGD = &network.IGDPermissions{ClientB: true}
	current, _, err := Applied(c)
	if err != nil {
		t.Fatal(err)
	}
	preserve, err := prev.ResolveLinked(current, false)
	if err != nil || !reflect.DeepEqual(preserve.Sections.Network.Edge.IGD, c.IGD) {
		t.Fatal("old document reset permission", err)
	}
}

func TestIGDWithPermissions(t *testing.T) {
	c := networkExample()
	before, _, err := Applied(c)
	if err != nil {
		t.Fatal(err)
	}
	perm := network.IGDPermissions{ClientA: true}
	next := c
	next.IGD = &perm
	doc, _, err := Applied(next)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Encode(doc)
	if err != nil {
		t.Fatal(err)
	}
	y, err := EncodeYAML(doc)
	if err != nil {
		t.Fatal(err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		t.Fatal(err)
	}
	raw = compact.Bytes()
	restored, err := DecodeYAML(y)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		"agent.contract.privilegedagent.Request.igd",
		"firewall.network.IGDPermissions.client_a",
		"firewall.network.IGDPermissions.client_b",
		"sections.network.edge.igd",
		"sections.network.edge.igd.client_a",
		"sections.network.edge.igd.client_b",
	} {
		if !bytes.Contains(raw, []byte(`"igd":{"client_a":true,"client_b":false}`)) || !reflect.DeepEqual(restored.Sections.Network.Edge.IGD, &perm) {
			t.Fatal(field)
		}
		if bytes.Contains(raw, []byte("grants")) || bytes.Contains(y, []byte("owner.sock")) {
			t.Fatal(field)
		}
	}
	if _, err := restored.ResolveLinked(before, false); err == nil {
		t.Fatal("permissions require explicit replacement")
	}
	applied, err := restored.ResolveLinked(before, true)
	if err != nil {
		t.Fatal(err)
	}
	got, err := applied.LinkedOwners(c)
	if err != nil || !reflect.DeepEqual(got.IGD, &perm) {
		t.Fatal(err)
	}
	again, err := applied.LinkedOwners(got)
	if err != nil || !reflect.DeepEqual(again.IGD, &perm) {
		t.Fatal("repeat", err)
	}
	for _, bad := range []string{`"grants":[],`, `"active":true,`, `"expires":1,`, `"client_a":false,`} {
		if _, err := Decode(bytes.Replace(raw, []byte(`"igd":{`), []byte(`"igd":{`+bad), 1)); err == nil {
			t.Fatal(bad)
		}
	}
}
