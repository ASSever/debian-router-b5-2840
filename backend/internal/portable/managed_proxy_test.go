package portable

import (
	"bytes"
	"strings"
	"testing"
)

func TestBeforeManagedProxy(t *testing.T) {
	before := []byte(`{"format":"b5.configuration","schema":1,"sections":{"proxy":{"subscription_ref":"proxy-subscription"}}}`)
	d, e := Decode(before)
	if e != nil {
		t.Fatal(e)
	}
	j, e := Encode(d)
	if e != nil {
		t.Fatal(e)
	}
	y, e := EncodeYAML(d)
	if e != nil {
		t.Fatal(e)
	}
	for _, id := range []string{
		"proxy.network.managedGrant.domain",
		"proxy.network.managedGrant.fingerprint",
		"proxy.network.managedGrant.generation",
		"proxy.network.managedGrant.lan",
		"proxy.network.managedGrant.policy",
		"proxy.network.managedGrant.revision",
		"proxy.network.managedGrant.source",
		"proxy.network.managedGrant.wan",
	} {
		name := strings.TrimPrefix(id, "proxy.network.managedGrant.")
		if bytes.Contains(j, []byte(`"`+name+`"`)) || bytes.Contains(y, []byte(name+":")) {
			t.Fatal(id)
		}
	}
}

func TestWithManagedProxy(t *testing.T) {
	for _, id := range []string{
		"proxy.network.managedGrant.domain",
		"proxy.network.managedGrant.fingerprint",
		"proxy.network.managedGrant.generation",
		"proxy.network.managedGrant.lan",
		"proxy.network.managedGrant.policy",
		"proxy.network.managedGrant.revision",
		"proxy.network.managedGrant.source",
		"proxy.network.managedGrant.wan",
	} {
		name := strings.TrimPrefix(id, "proxy.network.managedGrant.")
		attempt := []byte(`{"format":"b5.configuration","schema":1,"sections":{"proxy":{"subscription_ref":"proxy-subscription","` + name + `":"local"}}}`)
		if _, e := Decode(attempt); e == nil {
			t.Fatal("imported local authority", id)
		}
		if _, e := DecodeYAML([]byte("format: b5.configuration\nschema: 1\nsections:\n  proxy:\n    subscription_ref: proxy-subscription\n    " + name + ": local\n")); e == nil {
			t.Fatal("imported local authority", id)
		}
	}
}
