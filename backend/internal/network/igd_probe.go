package network

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// This is an opt-in, read-only interoperability probe. Neither the network
// service nor a control point may choose its scope or grant firewall access.
const (
	igdClient   = "192.0.2.10"
	igdLAN      = "192.0.2.1"
	igdExternal = "198.51.100.1"
	igdHTTP     = igdLAN + ":49152"
	igdSSDP     = "239.255.255.250:1900"
	igdDevice   = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
	igdService  = "urn:schemas-upnp-org:service:WANIPConnection:1"
	igdUUID     = "uuid:a137f766-b6fb-47eb-94eb-6bc6811b1061"
	igdSOAP     = "http://schemas.xmlsoap.org/soap/envelope/"
	igdAction   = "GetExternalIPAddress"
)

const igdRootXML = `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major><minor>0</minor></specVersion>
<device><deviceType>` + igdDevice + `</deviceType>
<friendlyName>B5 isolated IGD probe</friendlyName><manufacturer>B5</manufacturer>
<modelName>IGD probe</modelName><UDN>` + igdUUID + `</UDN>
<deviceList><device><deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
<friendlyName>Test WAN</friendlyName><manufacturer>B5</manufacturer><modelName>WAN</modelName>
<UDN>uuid:8b105a71-d295-4dde-9c52-05f06c2a0a9f</UDN>
<deviceList><device><deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
<friendlyName>Test connection</friendlyName><manufacturer>B5</manufacturer><modelName>IPv4</modelName>
<UDN>uuid:3f8bb967-fc3e-4dfe-8cd2-3cd2055b024c</UDN>
<serviceList><service><serviceType>` + igdService + `</serviceType>
<serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>
<SCPDURL>/wan.xml</SCPDURL><controlURL>/control</controlURL><eventSubURL/></service></serviceList>
</device></deviceList></device></deviceList></device></root>`

const igdServiceXML = `<?xml version="1.0"?>
<scpd xmlns="urn:schemas-upnp-org:service-1-0"><specVersion><major>1</major><minor>0</minor></specVersion>
<actionList><action><name>GetExternalIPAddress</name><argumentList><argument>
<name>NewExternalIPAddress</name><direction>out</direction><relatedStateVariable>ExternalIPAddress</relatedStateVariable>
</argument></argumentList></action></actionList>
<serviceStateTable><stateVariable sendEvents="no"><name>ExternalIPAddress</name><dataType>string</dataType>
</stateVariable></serviceStateTable></scpd>`

func igdSearch(data []byte) string {
	if len(data) > 1024 || !bytes.HasSuffix(data, []byte("\r\n\r\n")) {
		return ""
	}
	input := bufio.NewReader(bytes.NewReader(data))
	r, err := http.ReadRequest(input)
	if err != nil {
		return ""
	}
	defer r.Body.Close()
	if r.Method != "M-SEARCH" || r.RequestURI != "*" || r.Proto != "HTTP/1.1" || r.Host != igdSSDP ||
		input.Buffered() != 0 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 ||
		len(r.Header.Values("MAN")) != 1 || r.Header.Get("MAN") != `"ssdp:discover"` ||
		len(r.Header.Values("ST")) != 1 || len(r.Header.Values("MX")) != 1 {
		return ""
	}
	if mx := r.Header.Get("MX"); len(mx) != 1 || mx[0] < '1' || mx[0] > '5' {
		return ""
	}
	switch r.Header.Get("ST") {
	case "ssdp:all", "upnp:rootdevice":
		return "upnp:rootdevice"
	case igdDevice:
		return igdDevice
	}
	return ""
}

func igdReply(target string) string {
	return "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=5\r\nEXT:\r\nLOCATION: http://" + igdHTTP +
		"/root.xml\r\nSERVER: Linux/6 UPnP/1.0 B5/1\r\nST: " + target + "\r\nUSN: " + igdUUID + "::" + target + "\r\n\r\n"
}

// Only an empty GetExternalIPAddress is understood. Match the complete XML
// structure, including the namespaces, rather than dispatching on a header.
func igdEmptyAction(r io.Reader) bool {
	d := xml.NewDecoder(r)
	names := []xml.Name{{Space: igdSOAP, Local: "Envelope"}, {Space: igdSOAP, Local: "Body"}, {Space: igdService, Local: igdAction}}
	pos := 0
	for {
		tok, err := d.Token()
		if err != nil {
			return err == io.EOF && pos == 6
		}
		switch v := tok.(type) {
		case xml.StartElement:
			if pos >= 3 || v.Name != names[pos] {
				return false
			}
			pos++
		case xml.EndElement:
			if pos < 3 || pos >= 6 || v.Name != names[5-pos] {
				return false
			}
			pos++
		case xml.CharData:
			if len(bytes.TrimSpace(v)) != 0 {
				return false
			}
		case xml.ProcInst:
			if pos != 0 || v.Target != "xml" {
				return false
			}
		default:
			return false
		}
	}
}

func igdResponse(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
	w.WriteHeader(status)
	fmt.Fprintf(w, `<?xml version="1.0"?><s:Envelope xmlns:s="%s" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>%s</s:Body></s:Envelope>`, igdSOAP, body)
}

func igdFault(w http.ResponseWriter, code int, reason string) {
	igdResponse(w, 500, fmt.Sprintf(`<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring>`+
		`<detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>%d</errorCode>`+
		`<errorDescription>%s</errorDescription></UPnPError></detail></s:Fault>`, code, reason))
}

func igdHandle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	source, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || source.Addr().String() != igdClient || r.Host != igdHTTP || len(r.Header.Values("Origin")) != 0 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.Method == "GET" && r.ContentLength == 0 && (r.RequestURI == "/root.xml" || r.RequestURI == "/wan.xml") {
		w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
		if r.RequestURI == "/root.xml" {
			io.WriteString(w, igdRootXML)
		} else {
			io.WriteString(w, igdServiceXML)
		}
		return
	}
	if r.Method != "POST" || r.RequestURI != "/control" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.ContentLength <= 0 || r.ContentLength > 4096 {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	media, opts, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "text/xml" || len(r.Header.Values("Content-Type")) != 1 || (opts["charset"] != "" && !strings.EqualFold(opts["charset"], "utf-8")) {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	if len(r.Header.Values("SOAPAction")) != 1 || r.Header.Get("SOAPAction") != `"`+igdService+"#"+igdAction+`"` {
		igdFault(w, 401, "Invalid Action")
		return
	}
	if !igdEmptyAction(http.MaxBytesReader(w, r.Body, 4096)) {
		igdFault(w, 402, "Invalid Args")
		return
	}
	igdResponse(w, 200, `<u:GetExternalIPAddressResponse xmlns:u="`+igdService+`"><NewExternalIPAddress>`+igdExternal+`</NewExternalIPAddress></u:GetExternalIPAddressResponse>`)
}

func igdAllowed(addr net.Addr) bool {
	peer, ok := addr.(*net.UDPAddr)
	return ok && peer.IP.String() == igdClient && peer.Port >= 1024
}
