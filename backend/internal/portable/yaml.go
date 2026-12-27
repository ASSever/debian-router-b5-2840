package portable

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"

	"go.yaml.in/yaml/v4"
	"go.yaml.in/yaml/v4/plugin/aliasdata"
	"go.yaml.in/yaml/v4/plugin/loaderlimits"
	"go.yaml.in/yaml/v4/plugin/mergekey"
)

// Bound the cost before composing a node tree. Count potential entries
// conservatively even inside comments and quoted values. Guessing where
// a YAML scalar ends could hide an entire flow sequence from this guard.
const yamlWorkLimit = 131072

func yamlBudget(raw []byte) *Issue {
	work := 0
	for i, b := range raw {
		switch b {
		case '\n':
			if i == 0 || raw[i-1] != '\r' {
				work++
			}
		case '\r', ',', '[', '{':
			work++
		case '-':
			if i+1 < len(raw) && (raw[i+1] == ' ' || raw[i+1] == '\t') {
				work++
			}
		case '%':
			if i == 0 || raw[i-1] == '\n' || raw[i-1] == '\r' || i == 3 && bytes.HasPrefix(raw, []byte("\xef\xbb\xbf")) {
				return inputPosition(raw, int64(i)).locate(issue("$", "yaml_directive"))
			}
		}
		if work > yamlWorkLimit {
			return inputPosition(raw, int64(i)).locate(issue("$", "yaml_work_limit"))
		}
	}
	return nil
}

func nodePosition(n *yaml.Node) position { return position{n.Line, n.Column} }
func yamlFailure(err error) *Issue {
	p := position{1, 1}
	var one *yaml.LoadError
	var many *yaml.LoadErrors
	if errors.As(err, &many) && len(many.Errors) > 0 {
		one = many.Errors[0]
	} else {
		errors.As(err, &one)
	}
	if one != nil {
		p = position{one.Mark.Line, one.Mark.Column}
	}
	// Parser messages and context can contain private text.
	return p.locate(issue("$", "invalid_yaml"))
}

// Read the next root as a Node as well. A second document must never be
// constructed as a Go map, even temporarily.
func readYAML(raw []byte) (*yaml.Node, *Issue) {
	aliases, err := aliasdata.New(aliasdata.WithDisable(true))
	if err != nil {
		return nil, yamlFailure(err)
	}
	loader, err := yaml.NewLoader(bytes.NewReader(raw), yaml.WithPlugin(
		loaderlimits.New(loaderlimits.DepthValue(maxDepth), loaderlimits.AliasValue(0)),
		aliases, mergekey.New(mergekey.WithDisable(true))))
	if err != nil {
		return nil, yamlFailure(err)
	}
	var root, extra yaml.Node
	if err := loader.Load(&root); err != nil {
		return nil, yamlFailure(err)
	}
	if err := loader.Load(&extra); err != io.EOF {
		if err != nil {
			return nil, yamlFailure(err)
		}
		return nil, nodePosition(&extra).locate(issue("$", "extra_document"))
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) != 1 {
		return nil, yamlFailure(nil)
	}
	return root.Content[0], nil
}

type yamlProjection struct {
	bytes.Buffer
	marks []sourceMark
	// Recovery is only for file diagnostics. A placeholder can never pass
	// the schema, and preserves the exact location of the rejected scalar.
	recoverScalars bool
	invalid        map[int64]string
}

func (p *yamlProjection) mark(n *yaml.Node) {
	p.marks = append(p.marks, sourceMark{int64(p.Len()), nodePosition(n)})
}
func explicit(n *yaml.Node) bool {
	return n.Anchor != "" || n.Alias != nil || n.Kind == yaml.AliasNode || n.Style&yaml.TaggedStyle != 0 || n.Tag == "!"
}

var decimalInteger = regexp.MustCompile("^-?(0|[1-9][0-9]*)$")

func (p *yamlProjection) appendNode(n *yaml.Node, depth int) *Issue {
	fail := func(code string) *Issue { return nodePosition(n).locate(issue("$", code)) }
	if explicit(n) {
		return fail("yaml_extension")
	}
	if p.Len() > Limit {
		return fail("document_too_large")
	}
	if n.Kind != yaml.ScalarNode && depth >= maxDepth {
		return fail("depth_limit")
	}
	switch n.Kind {
	case yaml.MappingNode:
		if len(n.Content)%2 != 0 {
			return fail("invalid_yaml")
		}
		if len(n.Content) > maxKeys*2 {
			return nodePosition(n.Content[maxKeys*2]).locate(issue("$", "collection_limit"))
		}
		p.WriteByte('{')
		p.mark(n)
		seen := map[string]bool{}
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if explicit(k) || k.Kind != yaml.ScalarNode || k.ShortTag() != "!!str" || k.Value == "<<" {
				return nodePosition(k).locate(issue("$", "invalid_yaml_key"))
			}
			if seen[k.Value] {
				return nodePosition(k).locate(issue("$", "duplicate_key"))
			}
			seen[k.Value] = true
			if i > 0 {
				p.WriteByte(',')
			}
			key, _ := json.Marshal(k.Value)
			p.Write(key)
			p.mark(k)
			p.WriteByte(':')
			if e := p.appendNode(n.Content[i+1], depth+1); e != nil {
				return e
			}
		}
		p.WriteByte('}')
	case yaml.SequenceNode:
		if len(n.Content) > maxItems {
			return nodePosition(n.Content[maxItems]).locate(issue("$", "collection_limit"))
		}
		p.WriteByte('[')
		p.mark(n)
		for i, v := range n.Content {
			if i > 0 {
				p.WriteByte(',')
			}
			if e := p.appendNode(v, depth+1); e != nil {
				return e
			}
		}
		p.WriteByte(']')
	case yaml.ScalarNode:
		invalid := func(code string) *Issue {
			if !p.recoverScalars {
				return fail(code)
			}
			if p.invalid == nil {
				p.invalid = make(map[int64]string)
			}
			p.invalid[int64(p.Len())] = code
			p.WriteString("null")
			p.mark(n)
			return nil
		}
		switch n.ShortTag() {
		case "!!str":
			data, _ := json.Marshal(n.Value)
			p.Write(data)
		case "!!bool":
			if n.Value != "true" && n.Value != "false" {
				return invalid("boolean_required")
			}
			p.WriteString(n.Value)
		case "!!int":
			if !decimalInteger.MatchString(n.Value) {
				return invalid("integer_required")
			}
			p.WriteString(n.Value)
		case "!!null":
			return invalid("null_not_allowed")
		default:
			return invalid("unsupported_yaml_scalar")
		}
	default:
		return fail("yaml_extension")
	}
	p.mark(n)
	return nil
}

func yamlSource(raw []byte) (source, *Issue) { return projectYAML(raw, false) }

func projectYAML(raw []byte, recoverScalars bool) (source, *Issue) {
	if e := inputBound(raw); e != nil {
		return source{}, e
	}
	if e := yamlBudget(raw); e != nil {
		return source{}, e
	}
	root, e := readYAML(raw)
	if e != nil {
		return source{}, e
	}
	p := yamlProjection{recoverScalars: recoverScalars}
	if e := p.appendNode(root, 0); e != nil {
		return source{}, e
	}
	if p.Len() > Limit {
		return source{}, nodePosition(root).locate(issue("$", "document_too_large"))
	}
	return source{data: p.Bytes(), marks: p.marks, invalid: p.invalid}, nil
}

func DecodeYAML(raw []byte) (Document, error) {
	s, e := yamlSource(raw)
	if e != nil {
		return Document{}, e
	}
	return s.decode()
}

// The canonical JSON contains a fixed key vocabulary and no arbitrary
// object keys. Keep its field order, quote all string values and emit
// block collections. Re-read before releasing bytes to the caller.
func styleYAML(n *yaml.Node, key bool) {
	n.Style = 0
	if n.Kind == yaml.ScalarNode && n.ShortTag() == "!!str" && !key {
		n.Style = yaml.DoubleQuotedStyle
	}
	for i, c := range n.Content {
		styleYAML(c, n.Kind == yaml.MappingNode && i%2 == 0)
	}
}

func EncodeYAML(d Document) ([]byte, error) {
	data, err := Encode(d)
	if err != nil {
		return nil, err
	}
	root, e := readYAML(data)
	if e != nil {
		return nil, e
	}
	styleYAML(root, false)
	body, err := yaml.Dump(root, yaml.WithLineWidth(-1))
	if err != nil {
		return nil, issue("$", "yaml_encoding")
	}
	after, err := DecodeYAML(body)
	if err != nil {
		return nil, err
	}
	round, err := json.MarshalIndent(after, "", "  ")
	if err != nil || !bytes.Equal(round, bytes.TrimSpace(data)) {
		return nil, issue("$", "yaml_round_trip")
	}
	return body, nil
}
