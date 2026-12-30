package network

import (
	"bytes"
	"encoding/xml"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode"
)

type igdDispatch func(igdRequest) int
type igdArgument struct{ name, kind string }

var igdArguments = []igdArgument{
	{"RemoteHost", "string"}, {"ExternalPort", "ui2"}, {"PortMappingProtocol", "string"},
	{"InternalPort", "ui2"}, {"InternalClient", "string"}, {"PortMappingEnabled", "boolean"},
	{"PortMappingDescription", "string"}, {"PortMappingLeaseDuration", "ui4"},
}

func (a igdArgument) wire() string {
	if a.name == "PortMappingDescription" {
		return "NewPortMappingDescription"
	}
	return "New" + strings.TrimPrefix(a.name, "PortMapping")
}

func igdLeaseDescription() string {
	var actions, variables strings.Builder
	for _, action := range []string{igdAdd, igdDelete} {
		actions.WriteString("<action><name>" + action + "</name><argumentList>")
		for i, a := range igdArguments {
			if action == igdDelete && i == 3 {
				break
			}
			actions.WriteString("<argument><name>" + a.wire() + "</name><direction>in</direction><relatedStateVariable>" + a.name + "</relatedStateVariable></argument>")
			if action == igdAdd {
				variables.WriteString(`<stateVariable sendEvents="no"><name>` + a.name + "</name><dataType>" + a.kind + "</dataType></stateVariable>")
			}
		}
		actions.WriteString("</argumentList></action>")
	}
	s := strings.Replace(igdServiceXML, "</actionList>", actions.String()+"</actionList>", 1)
	return strings.Replace(s, "</serviceStateTable>", variables.String()+"</serviceStateTable>", 1)
}

// Require the complete action with arguments in SCPD order. Reject nested
// values, duplicate fields, trailing XML, directives and unexpected attributes.
func igdDecodeAction(reader io.Reader, action string, count int) ([]string, bool) {
	d := xml.NewDecoder(reader)
	names := []xml.Name{{Space: igdSOAP, Local: "Envelope"}, {Space: igdSOAP, Local: "Body"}, {Space: igdService, Local: action}}
	fields := make([]string, 0, count)
	depth := 0
	finished, closing := false, false
	var arg xml.Name
	var value strings.Builder
	for {
		token, err := d.Token()
		if err != nil {
			return fields, err == io.EOF && finished
		}
		switch v := token.(type) {
		case xml.StartElement:
			if closing || depth > 3 {
				return nil, false
			}
			for _, attr := range v.Attr {
				if attr.Name.Space == "xmlns" || attr.Name == (xml.Name{Local: "xmlns"}) {
					continue
				}
				if depth != 0 || attr.Name != (xml.Name{Space: igdSOAP, Local: "encodingStyle"}) || attr.Value != "http://schemas.xmlsoap.org/soap/encoding/" {
					return nil, false
				}
			}
			if depth < 3 {
				if v.Name != names[depth] || len(fields) > 0 {
					return nil, false
				}
			} else {
				if len(fields) >= count || v.Name.Space != "" || v.Name.Local != igdArguments[len(fields)].wire() {
					return nil, false
				}
				arg = v.Name
				value.Reset()
			}
			depth++
		case xml.EndElement:
			depth--
			if depth == 3 {
				if v.Name != arg {
					return nil, false
				}
				fields = append(fields, value.String())
			} else {
				closing = true
				if len(fields) != count || depth < 0 || v.Name != names[depth] {
					return nil, false
				}
				if depth == 0 {
					finished = true
				}
			}
		case xml.CharData:
			if depth == 4 {
				value.Write(v)
			} else if len(bytes.TrimSpace(v)) != 0 {
				return nil, false
			}
		case xml.ProcInst:
			if depth != 0 || finished || v.Target != "xml" {
				return nil, false
			}
		default:
			return nil, false
		}
	}
}

func igdMapping(reader io.Reader, action, source string) (igdRequest, bool) {
	q := igdRequest{Action: action, Source: source}
	count := len(igdArguments)
	if action == igdDelete {
		count = 3
	}
	args, ok := igdDecodeAction(reader, action, count)
	if !ok || args[0] != "" {
		return q, false
	}
	external, err := strconv.ParseUint(args[1], 10, 16)
	if err != nil {
		return q, false
	}
	q.External = uint16(external)
	q.Protocol = args[2]
	if action == igdDelete {
		return q, true
	}
	internal, e := strconv.ParseUint(args[3], 10, 16)
	seconds, f := strconv.ParseUint(args[7], 10, 32)
	if e != nil || f != nil || args[5] != "1" || len(args[6]) > 64 || strings.IndexFunc(args[6], unicode.IsControl) >= 0 {
		return q, false
	}
	q.Internal = uint16(internal)
	q.Target = args[4]
	q.Seconds = uint32(seconds)
	return q, true
}

func igdMappingResponse(w http.ResponseWriter, r *http.Request, source, action string, dispatch igdDispatch) {
	q, ok := igdMapping(http.MaxBytesReader(w, r.Body, 4096), action, source)
	if !ok {
		igdFault(w, 402, "Invalid Args")
		return
	}
	code := dispatch(q)
	switch code {
	case 0:
		igdResponse(w, 200, `<u:`+action+`Response xmlns:u="`+igdService+`"/>`)
	case 402:
		igdFault(w, code, "Invalid Args")
	case 606:
		igdFault(w, code, "Action not authorized")
	case 714:
		igdFault(w, code, "NoSuchEntryInArray")
	case 718:
		igdFault(w, code, "ConflictInMappingEntry")
	default:
		igdFault(w, 501, "Action Failed")
	}
}
