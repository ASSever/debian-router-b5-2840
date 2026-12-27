package portable

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"reflect"
	"slices"
	"strings"
)

const IssueLimit = 32

// The wire result has no document, supplied keys, values or parser messages.
type Diagnostic struct {
	Code   string `json:"code"`
	Path   string `json:"path"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
	Fix    string `json:"fix"`
	FixEN  string `json:"fix_en"`
}

type Validation struct {
	Valid     bool         `json:"valid"`
	Truncated bool         `json:"truncated"`
	Issues    []Diagnostic `json:"issues"`
}

// Candidate belongs to a single request. Keep original order and source
// offsets until both local diagnostics and target checks are complete.
type Candidate struct {
	source     source
	doc        Document
	offsets    map[string]int64
	unreadable map[string]bool
	result     Validation
}

func (c *Candidate) report(path, code string, p position) {
	if len(c.result.Issues) == IssueLimit {
		c.result.Truncated = true
		return
	}
	fix := correction(code)
	c.result.Issues = append(c.result.Issues, Diagnostic{code, path, max(1, p.line), max(1, p.column), fix.ru, fix.en})
}

func parentPath(path string) string {
	if i := strings.LastIndexAny(path, ".["); i >= 0 {
		return path[:i]
	}
	return "$"
}

func (c *Candidate) add(path, code string) {
	if c.result.Truncated || c.unreadable[path] {
		return
	}
	for _, old := range c.result.Issues {
		if old.Path == path && old.Code == code {
			return
		}
	}
	for key := path; ; key = parentPath(key) {
		if off, ok := c.offsets[key]; ok || key == "$" {
			c.report(path, code, c.source.at(off))
			return
		}
	}
}

// A malformed value suppresses diagnostics that would be inferred from its
// zero value. Unknown keys never hide problems in neighbouring fields.
func (c *Candidate) broken(path string) bool {
	for key := range c.unreadable {
		if key == path || strings.HasPrefix(key, path+".") || strings.HasPrefix(key, path+"[") {
			return true
		}
	}
	return false
}

func (c *Candidate) reject(path, code string) {
	c.add(path, code)
	c.unreadable[path] = true
}

func (c *Candidate) start(dec *jsontext.Decoder) int64 {
	return tokenStart(c.source.data, dec.InputOffset())
}

// The bounded syntax pass has already checked delimiters, duplicate
// keys, UTF-8 and depth. Only declared fields enter the typed document.
func (c *Candidate) scan(dec *jsontext.Decoder, dst reflect.Value, path string) {
	if c.result.Truncated {
		return
	}
	c.offsets[path] = c.start(dec)
	kind := dec.PeekKind()
	if kind == 'n' {
		code := c.source.invalid[c.offsets[path]]
		if code == "" {
			code = "null_not_allowed"
		}
		c.reject(path, code)
		dec.ReadToken()
		return
	}
	if dst.Kind() == reflect.Pointer {
		dst.Set(reflect.New(dst.Type().Elem()))
		dst = dst.Elem()
	}
	wrong := func(code string) {
		c.reject(path, code)
		dec.SkipValue()
	}
	switch dst.Kind() {
	case reflect.Struct:
		if kind != '{' {
			wrong("object_required")
			return
		}
		dec.ReadToken()
		declared := fields(dst.Type())
		seen := make([]bool, len(declared))
		for dec.PeekKind() != '}' && !c.result.Truncated {
			at := c.start(dec)
			name, _ := dec.ReadToken()
			key := name.String()
			i := slices.IndexFunc(declared, func(f field) bool { return f.name == key })
			if i < 0 {
				c.report(path, "unknown_field", c.source.at(at))
				dec.SkipValue()
				continue
			}
			seen[i] = true
			c.scan(dec, dst.Field(i), fieldPath(path, declared[i].name))
		}
		if c.result.Truncated {
			return
		}
		dec.ReadToken()
		for i, f := range declared {
			if !seen[i] && !f.optional {
				c.reject(fieldPath(path, f.name), "field_required")
			}
		}
	case reflect.Slice:
		if kind != '[' {
			wrong("array_required")
			return
		}
		dec.ReadToken()
		dst.Set(reflect.MakeSlice(dst.Type(), 0, 0))
		for i := 0; dec.PeekKind() != ']' && !c.result.Truncated; i++ {
			key := fmt.Sprintf("%s[%d]", path, i)
			if i >= listLimit(path) {
				if i == listLimit(path) {
					c.report(key, "collection_limit", c.source.at(c.start(dec)))
					c.unreadable[path] = true
				}
				dec.SkipValue()
				continue
			}
			dst.Set(reflect.Append(dst, reflect.Zero(dst.Type().Elem())))
			c.scan(dec, dst.Index(i), key)
		}
		if !c.result.Truncated {
			dec.ReadToken()
		}
	case reflect.String:
		if kind != '"' {
			wrong("string_required")
			return
		}
		tok, _ := dec.ReadToken()
		dst.SetString(tok.String())
	case reflect.Bool:
		if kind != 't' && kind != 'f' {
			wrong("boolean_required")
			return
		}
		tok, _ := dec.ReadToken()
		dst.SetBool(tok.Bool())
	case reflect.Int, reflect.Uint16, reflect.Uint32:
		if kind != '0' {
			wrong("integer_required")
			return
		}
		tok, _ := dec.ReadToken()
		if strings.ContainsAny(tok.String(), ".eE+") {
			c.reject(path, "integer_required")
			return
		}
		n, err := tok.Int()
		if err != nil || n < -maxExactInteger || n > maxExactInteger {
			c.reject(path, "integer_out_of_range")
		} else if dst.Kind() == reflect.Int {
			dst.SetInt(n)
		} else if n < 0 || dst.OverflowUint(uint64(n)) || tok.String() == "-0" {
			c.reject(path, "integer_out_of_range")
		} else {
			dst.SetUint(uint64(n))
		}
	default:
		wrong("unsupported_type")
	}
}

// Inspect stops on unsafe syntax. Otherwise it checks independent fields
// in the original document, without sorting it or contacting any owner.
func Inspect(raw []byte, format string) *Candidate {
	c := &Candidate{offsets: map[string]int64{}, unreadable: map[string]bool{}, result: Validation{Issues: []Diagnostic{}}}
	var fail *Issue
	switch format {
	case "json":
		fail = inputBound(raw)
		c.source = source{data: raw}
	case "yaml":
		c.source, fail = projectYAML(raw, true)
	default:
		fail = issue("$", "unsupported_format")
	}
	if fail == nil {
		fail = c.source.checkStructure(false)
	}
	if fail != nil {
		c.report(fail.Path, fail.Code, position{fail.Line, fail.Column})
		return c
	}
	c.scan(jsontext.NewDecoder(bytes.NewReader(c.source.data)), reflect.ValueOf(&c.doc).Elem(), "$")
	if !c.result.Truncated {
		c.checkFields()
	}
	return c
}

// SyntaxFailure distinguishes an unsafe parse from a traversable document.
func (c *Candidate) SyntaxFailure() (Validation, bool) {
	return c.result, len(c.offsets) == 0
}

// ValidateAgainst accepts only the confirmed projection of the destination.
// A failed check never returns a partially usable document.
func (c *Candidate) ValidateAgainst(target Document) (Document, Validation) {
	c.result.Valid = false
	if len(c.offsets) > 0 && !c.result.Truncated {
		c.checkTarget(target.Sections)
	}
	if len(c.result.Issues) > 0 {
		return Document{}, c.result
	}
	// Enforce the same invariants as the export and CLI even if the schema grows.
	if err := c.doc.Validate(); err != nil {
		e := err.(*Issue)
		c.add(e.Path, e.Code)
		return Document{}, c.result
	}
	doc := c.doc.Canonical()
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil || len(data)+1 > Limit {
		c.add("$", "document_too_large")
		return Document{}, c.result
	}
	c.result.Valid = true
	return doc, c.result
}
