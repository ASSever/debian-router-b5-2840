package portable

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestYAMLPair(t *testing.T) {
	raw := fixture(t, "paired-v1")
	doc, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	golden, err := os.ReadFile("testdata/paired-v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	golden = bytes.ReplaceAll(golden, []byte("\r\n"), []byte("\n"))
	data, err := EncodeYAML(doc)
	if err != nil || !bytes.Equal(golden, data) {
		t.Fatal("noncanonical YAML", err)
	}
	withComments := append([]byte("# учебный пример\n---\n"), bytes.Replace(data, []byte("schema: 1"), []byte("schema: 1 # комментарий"), 1)...)
	round, err := DecodeYAML(withComments)
	if err != nil || !reflect.DeepEqual(round, doc) {
		t.Fatal("content, order, or type changed", err)
	}
	got, err := Encode(round)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatal("JSON round trip", err)
	}
	for _, name := range []string{"001", "2026-03-04", "да: нет", "01:02:03:04:05:06", "foo # bar", "!tag", "null", "true", "on", "0x20", "<<", "😺", "Пример \"дом\""} {
		doc.Sections.Devices.Items[0].Name = name
		out, err := EncodeYAML(doc)
		if err != nil {
			t.Fatal(err)
		}
		check, err := DecodeYAML(out)
		if err != nil || check.Sections.Devices.Items[0].Name != name {
			t.Fatal("ambiguous text changed", err)
		}
	}
}

func TestYAMLNegativeCorpus(t *testing.T) {
	const head = "format: b5.configuration\nschema: 1\n"
	const complete = head + "sections: {}\n"
	for _, tc := range []struct {
		name, raw string
		line      int
	}{
		{"second", complete + "---\nprivate-marker: 1\n", 4},
		{"duplicate", head + "schema: private-marker\nsections: {}\n", 3},
		{"decoded duplicate", head + "\"sch\\u0065ma\": private-marker\nsections: {}\n", 3},
		{"tag", head + "sections: !private-marker {}", 3},
		{"scalar tag", "format: !!str b5.configuration\nschema: 1\nsections: {}", 1},
		{"anchor", head + "sections: &private-marker {}", 3},
		{"alias", head + "sections: *private-marker", 3},
		{"merge", head + "sections: {<<: {}}", 3},
		{"quoted merge", head + "sections: {\"<<\": {}}", 3},
		{"object key", head + "sections: {1: {}}", 3},
		{"compound key", head + "sections: {[a,b]: 5}", 3},
		{"missing", head + "sections: null", 3},
		{"float", head + "sections: .inf", 3},
		{"directive", "%TAG !x! tag:private-marker\n---\n" + complete, 1},
		{"wrong type", "format: b5.configuration\nschema: '1'\nsections: {}", 2},
		{"implicit octal", "format: b5.configuration\nschema: 01\nsections: {}", 2},
		{"unknown", head + "sections:\n  private-marker: 1", 4},
		{"invalid utf8", head + "sections: \xff", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeYAML([]byte(tc.raw))
			var e *Issue
			if !errors.As(err, &e) || e.Line != tc.line || e.Column < 1 || strings.Contains(err.Error(), "private-marker") {
				t.Fatal("unexpected diagnostic", err)
			}
		})
	}
	for _, raw := range []string{"{\n\"schema\": \"private-marker\"}", "{\n\"schema\":1,\n\"schema\":2}", "{\n\"private-marker\":1}"} {
		_, err := Decode([]byte(raw))
		var e *Issue
		if !errors.As(err, &e) || e.Line < 2 || e.Column < 1 || strings.Contains(err.Error(), "private-marker") {
			t.Fatal("unsafe JSON error", err)
		}
	}
}

func TestDocumentLimits(t *testing.T) {
	const small = `{"format":"b5.configuration","schema":1,"sections":{}}`
	check := func(raw string, ok bool) {
		t.Helper()
		j := source{data: []byte(raw)}
		if got := j.checkSyntax(); (got == nil) != ok {
			t.Fatalf("JSON limit, size %d: %v", len(raw), got)
		}
		y, e := yamlSource([]byte(raw))
		if e == nil {
			e = y.checkSyntax()
		}
		if (e == nil) != ok || e != nil && (e.Line < 1 || e.Column < 1) {
			t.Fatalf("YAML limit, size %d: %v", len(raw), e)
		}
	}
	for _, delta := range []int{-1, 0, 1} {
		ok := delta <= 0
		n := maxDepth + delta
		check(strings.Repeat("[", n)+"1"+strings.Repeat("]", n), ok)
		check("["+strings.Repeat("0,", maxItems+delta-1)+"0]", ok)
		keys := make([]string, maxKeys+delta)
		for i := range keys {
			keys[i] = fmt.Sprintf(`"k%d":true`, i)
		}
		check("{"+strings.Join(keys, ",")+"}", ok)
		check(strconv.Itoa(maxExactInteger+delta), ok)
		check(strconv.Itoa(-maxExactInteger-delta), ok)
		padded := []byte(small + strings.Repeat(" ", Limit+delta-len(small)))
		for _, decode := range []func([]byte) (Document, error){Decode, DecodeYAML} {
			_, err := decode(padded)
			if (err == nil) != ok {
				t.Fatal("byte limit", delta, err)
			}
		}
		for _, sep := range []string{"\n", "\r\n", ",", "[", "{", "- ", "-\t"} {
			raw := "a: [word \"" + strings.Repeat(sep, yamlWorkLimit+delta-1)
			if e := yamlBudget([]byte(raw)); (e == nil) != ok {
				t.Fatal("work limit", delta, e)
			}
		}
		ids := make([]string, 2048+delta)
		for i := range ids {
			ids[i] = strconv.Itoa(i)
		}
		checkDoc := Empty()
		destructive := true
		checkDoc.Sections.Devices = &Collection[Device]{Mode: "merge", Items: []Device{}, Delete: &ids, Destructive: &destructive}
		if _, err := EncodeYAML(checkDoc); (err == nil) != ok {
			t.Fatal("profile limit", delta, err)
		}
	}
}

func TestServerIDPrecision(t *testing.T) {
	for _, delta := range []int{-1, 0, 1} {
		raw := bytes.ReplaceAll(fixture(t, "paired-v1"), []byte("9007199254740991"), []byte(strconv.Itoa(maxExactInteger+delta)))
		doc, err := Decode(raw)
		if delta == 1 {
			if err == nil {
				t.Fatal("unsafe integer")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		transport := doc.Sections.Services.Transport
		g := transport.Routing.Groups[0]
		if g.Selected != maxExactInteger+delta || !slices.Contains(g.Members, g.Selected) || transport.Servers[0].ID != g.Selected {
			t.Fatal("member mismatch")
		}
	}
}
