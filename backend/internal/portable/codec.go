package portable

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"io"
	"reflect"
	"strings"
)

// Issue never contains keys or values supplied by the file. Paths are made
// from declared fields and numeric array indexes only.
type Issue struct {
	Path         string
	Code         string
	Offset       int64
	Line, Column int
}

func issue(path, code string) *Issue { return &Issue{Path: path, Code: code} }

type field struct {
	name     string
	optional bool
	typ      reflect.Type
	spec     string
}

func fields(t reflect.Type) []field {
	out := make([]field, 0, t.NumField())
	for i := range t.NumField() {
		f := t.Field(i)
		name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		spec := f.Tag.Get("spec")
		if table, ok := ownerSpecs[t]; ok {
			spec = table[name]
		}
		out = append(out, field{name, opts == "omitempty", f.Type, spec})
	}
	return out
}

func deref(t reflect.Type) reflect.Type {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t
}

func fieldPath(path, key string) string {
	if path == "$" {
		return key
	}
	return path + "." + key
}

func listLimit(path string) int {
	switch path {
	case "sections.services.transport.servers", "sections.network.dns.resolver.filter.allow", "sections.network.dns.resolver.filter.block":
		return maxItems
	default:
		return 2048
	}
}

// The declared Go shape bounds recursion. jsontext rejects repeated keys,
// invalid UTF-8 and unpaired surrogate escapes before ordinary unmarshalling.
func shape(dec *jsontext.Decoder, t reflect.Type, path string) (failure *Issue) {
	start := dec.InputOffset()
	defer func() {
		if failure != nil && failure.Offset == 0 {
			failure.Offset = start + 1
		}
	}()
	t = deref(t)
	token, err := dec.ReadToken()
	if err != nil {
		return issue(path, "invalid_json_or_duplicate_key")
	}
	if token.Kind() == 'n' {
		return issue(path, "null_not_allowed")
	}
	switch t.Kind() {
	case reflect.Struct:
		if token.Kind() != '{' {
			return issue(path, "object_required")
		}
		declared := fields(t)
		seen := make(map[string]bool, len(declared))
		for dec.PeekKind() != '}' {
			start = dec.InputOffset()
			key, err := dec.ReadToken()
			if err != nil || key.Kind() != '"' {
				return issue(path, "invalid_json_or_duplicate_key")
			}
			name := key.String()
			found := false
			for _, f := range declared {
				if f.name != name {
					continue
				}
				found = true
				seen[f.name] = true
				if e := shape(dec, f.typ, fieldPath(path, f.name)); e != nil {
					return e
				}
				break
			}
			if !found {
				return issue(path, "unknown_field")
			}
		}
		start = dec.InputOffset()
		if _, err := dec.ReadToken(); err != nil {
			return issue(path, "invalid_json")
		}
		for _, f := range declared {
			if !f.optional && !seen[f.name] {
				return issue(fieldPath(path, f.name), "field_required")
			}
		}
	case reflect.Slice:
		if token.Kind() != '[' {
			return issue(path, "array_required")
		}
		for index := 0; dec.PeekKind() != ']'; index++ {
			start = dec.InputOffset()
			if index >= listLimit(path) {
				return issue(path, "collection_limit")
			}
			if e := shape(dec, t.Elem(), fmt.Sprintf("%s[%d]", path, index)); e != nil {
				return e
			}
		}
		if _, err := dec.ReadToken(); err != nil {
			return issue(path, "invalid_json")
		}
	case reflect.String:
		if token.Kind() != '"' {
			return issue(path, "string_required")
		}
	case reflect.Bool:
		if token.Kind() != 't' && token.Kind() != 'f' {
			return issue(path, "boolean_required")
		}
	case reflect.Int, reflect.Uint16, reflect.Uint32:
		if token.Kind() != '0' {
			return issue(path, "integer_required")
		}
		s := token.String()
		if len(s) > 19 || strings.ContainsAny(s, ".eE+") {
			return issue(path, "integer_required")
		}
		if t.Kind() == reflect.Uint16 {
			n, err := token.Uint()
			if err != nil || n > 65535 {
				return issue(path, "port_out_of_range")
			}
		}
	default:
		return issue(path, "unsupported_type")
	}
	return nil
}

func decodeStrict(raw []byte, out any) error {
	if len(raw) > Limit {
		return issue("$", "document_too_large")
	}
	dec := jsontext.NewDecoder(bytes.NewReader(raw))
	if e := shape(dec, reflect.TypeOf(out), "$"); e != nil {
		if e.Offset == 0 {
			e.Offset = dec.InputOffset()
		}
		return e
	}
	if _, err := dec.ReadToken(); err != io.EOF {
		return issue("$", "extra_document")
	}
	if json.Unmarshal(raw, out) != nil {
		return issue("$", "invalid_value")
	}
	return nil
}

func Decode(raw []byte) (Document, error) {
	if e := inputBound(raw); e != nil {
		return Document{}, e
	}
	return (source{data: raw}).decode()
}

func Encode(d Document) ([]byte, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(d.Canonical(), "", "  ")
	if err != nil {
		return nil, issue("$", "invalid_document")
	}
	data = append(data, '\n')
	if len(data) > Limit {
		return nil, issue("$", "document_too_large")
	}
	// Also check required objects and slices constructed by internal callers.
	if _, err := Decode(data); err != nil {
		return nil, err
	}
	return data, nil
}

// Reference uses the same JSON tags and required-field rules as the decoder.
func Reference() string {
	var b strings.Builder
	b.WriteString("# Поля b5.configuration · схема 1\n\n")
	b.WriteString("Сформировано командой `router-api config-document reference`. [Правила и примеры](portable.md).\n\n")
	b.WriteString("| Поле | Тип | Обязательно при наличии родителя | Назначение, единицы и пределы |\n|---|---|---|---|\n")
	var walk func(reflect.Type, string)
	walk = func(t reflect.Type, path string) {
		for _, f := range fields(t) {
			key := fieldPath(path, f.name)
			typ := deref(f.typ)
			kind := map[reflect.Kind]string{reflect.Int: "integer", reflect.Uint16: "integer", reflect.Uint32: "integer", reflect.String: "string", reflect.Struct: "object", reflect.Bool: "boolean", reflect.Slice: "array"}[typ.Kind()]
			required := "да"
			if f.optional {
				required = "нет"
			}
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s |\n", key, kind, required, f.spec)
			if typ.Kind() == reflect.Slice {
				typ = typ.Elem()
				key += "[]"
			}
			if typ.Kind() == reflect.Struct {
				walk(typ, key)
			}
		}
	}
	walk(reflect.TypeFor[Document](), "$")
	return b.String()
}
