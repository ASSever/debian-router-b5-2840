package resolver

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"mime"
	"net"
	"net/http"
	"regexp"
	"strings"
)

var label = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func validHostname(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") || net.ParseIP(name) != nil || strings.HasSuffix(name, ".localhost") {
		return false
	}
	for _, part := range strings.Split(name, ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}

func (p Profile) encrypted(ctx context.Context, ip string, packet []byte) []byte {
	// Bootstrap is an explicit IP. ServerName is used for SNI and verification,
	// never resolved via the OS, a subscription or a tunnel.
	config := &tls.Config{ServerName: p.Hostname, MinVersion: tls.VersionTLS12}
	if p.Transport == "dot" {
		dialer := tls.Dialer{Config: config}
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, "853"))
		if err != nil {
			return nil
		}
		defer conn.Close()
		deadline, _ := ctx.Deadline()
		conn.SetDeadline(deadline)
		return stream(conn, packet)
	}
	if p.Transport != "doh" {
		return nil
	}
	const media = "application/dns-message"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+p.Hostname+"/dns-query", bytes.NewReader(packet))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", media)
	req.Header.Set("Accept", media)
	transport := http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: upstreamTimeout}).DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
		},
		TLSClientConfig: config, ForceAttemptHTTP2: true, TLSHandshakeTimeout: upstreamTimeout,
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 8192,
	}
	defer transport.CloseIdleConnections()
	// One exchange. No redirects, cookies, credentials or environment proxy.
	res, err := transport.RoundTrip(req)
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	typ, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || typ != media || res.StatusCode != http.StatusOK || res.ContentLength > 65535 {
		return nil
	}
	answer, err := io.ReadAll(io.LimitReader(res.Body, 65536))
	if err != nil || len(answer) > 65535 {
		return nil
	}
	return answer
}
