package portable

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	maxDepth        = 16
	maxKeys         = 64
	maxItems        = 4096
	maxExactInteger = 1<<53 - 1
)

// Positions count Unicode characters from one. The index of the JSON
// representation is private. Diagnostics never copy input keys or values.
type position struct{ line, column int }
type sourceMark struct {
	end int64
	position
}
type source struct {
	data    []byte
	marks   []sourceMark
	invalid map[int64]string
}

func (p position) locate(e *Issue) *Issue {
	e.Line = max(1, p.line)
	e.Column = max(1, p.column)
	return e
}
func inputPosition(raw []byte, offset int64) position {
	prefix := raw[:min(max(offset, 0), int64(len(raw)))]
	last := bytes.LastIndexByte(prefix, '\n')
	return position{1 + bytes.Count(prefix, []byte{'\n'}), 1 + utf8.RuneCount(prefix[last+1:])}
}
func (s source) at(end int64) position {
	if len(s.marks) > 0 {
		i := sort.Search(len(s.marks), func(i int) bool { return s.marks[i].end > end })
		return s.marks[min(i, len(s.marks)-1)].position
	}
	return inputPosition(s.data, end)
}
func (s source) failure(code string, offset int64) *Issue {
	e := issue("$", code)
	e.Offset = offset
	return s.at(offset).locate(e)
}
func inputBound(raw []byte) *Issue {
	if len(raw) > Limit {
		return inputPosition(raw, Limit).locate(issue("$", "document_too_large"))
	}
	if !utf8.Valid(raw) {
		i := 0
		for i < len(raw) {
			r, n := utf8.DecodeRune(raw[i:])
			if r == utf8.RuneError && n == 1 {
				break
			}
			i += n
		}
		return inputPosition(raw, int64(i)).locate(issue("$", "invalid_utf8"))
	}
	return nil
}
func tokenStart(raw []byte, offset int64) int64 {
	for offset < int64(len(raw)) && strings.ContainsRune(" \r\n\t:,", rune(raw[offset])) {
		offset++
	}
	return offset
}

// Bound collections even for unknown fields. jsontext checks decoded
// member names for duplicates before any conversion to a Go map.
func (s source) checkSyntax() *Issue { return s.checkStructure(true) }

func (s source) checkStructure(checkNumbers bool) *Issue {
	dec := jsontext.NewDecoder(bytes.NewReader(s.data))
	for {
		depth := dec.StackDepth()
		kind, count := dec.StackIndex(depth)
		start := tokenStart(s.data, dec.InputOffset())
		tok, err := dec.ReadToken()
		if err == io.EOF && depth == 0 && count == 1 {
			return nil
		}
		if depth == 0 && count > 0 {
			return s.failure("extra_document", start)
		}
		if err != nil {
			var syntax *jsontext.SyntacticError
			if errors.As(err, &syntax) {
				start = syntax.ByteOffset
			}
			return s.failure("invalid_json_or_duplicate_key", start)
		}
		switch tok.Kind() {
		case '}', ']':
			continue
		case '{', '[':
			if depth >= maxDepth {
				return s.failure("depth_limit", start)
			}
		case '0':
			if !checkNumbers {
				break
			}
			if strings.ContainsAny(tok.String(), ".eE+") {
				return s.failure("integer_required", start)
			}
			n, err := tok.Int()
			if err != nil || n < -maxExactInteger || n > maxExactInteger {
				return s.failure("integer_out_of_range", start)
			}
		}
		if kind == '[' && count >= maxItems || kind == '{' && count >= maxKeys*2 {
			return s.failure("collection_limit", start)
		}
	}
}

func (s source) decode() (Document, error) {
	if e := s.checkSyntax(); e != nil {
		return Document{}, e
	}
	var d Document
	if err := decodeStrict(s.data, &d); err != nil {
		var e *Issue
		if errors.As(err, &e) {
			e.Offset = tokenStart(s.data, max(e.Offset-1, 0))
			s.at(e.Offset).locate(e)
		}
		return Document{}, err
	}
	if err := d.Validate(); err != nil {
		var e *Issue
		if errors.As(err, &e) {
			s.positionFor(e.Path).locate(e)
		}
		return Document{}, err
	}
	return d.Canonical(), nil
}

// Use the closest declared parent for a missing field or a cross-field error.
func (s source) positionFor(path string) position {
	target := "/" + strings.NewReplacer(".", "/", "[", "/", "]", "").Replace(path)
	dec := jsontext.NewDecoder(bytes.NewReader(s.data))
	best := 0
	var offset int64
	for {
		start := tokenStart(s.data, dec.InputOffset())
		tok, err := dec.ReadToken()
		if err != nil {
			break
		}
		if tok.Kind() == '}' || tok.Kind() == ']' {
			continue
		}
		key := string(dec.StackPointer())
		if key == target {
			return s.at(start)
		}
		if len(key) > best && strings.HasPrefix(target, key+"/") {
			best = len(key)
			offset = start
		}
	}
	return s.at(offset)
}

func (e *Issue) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("%s: %s (%d:%d)", e.Path, e.Code, e.Line, e.Column)
	}
	return e.Path + ": " + e.Code
}
