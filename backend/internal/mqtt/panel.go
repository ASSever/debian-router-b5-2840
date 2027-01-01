package mqtt

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/managed"
	paho "github.com/eclipse/paho.mqtt.golang"
)

type Settings struct {
	Config
	Enabled  bool   `json:"enabled"`
	PlainLAN bool   `json:"plain_lan"`
	CA       string `json:"ca"`
}
type Secret struct {
	Username string `json:"username"`
	Password string `json:"password"`
}
type Change struct {
	Revision    string   `json:"revision"`
	Settings    Settings `json:"settings"`
	Credentials *Secret  `json:"credentials,omitempty"`
	Test        bool     `json:"test"`
}
type Panel struct {
	Settings   Settings   `json:"settings"`
	Revision   string     `json:"revision"`
	Configured bool       `json:"configured"`
	Manual     bool       `json:"manual"`
	State      string     `json:"state"`
	Published  *time.Time `json:"published,omitempty"`
	Tested     bool       `json:"tested"`
	Error      string     `json:"error,omitempty"`
}

type saved struct {
	Settings Settings
	Revision string
	Key      string
}

var revisionRE = regexp.MustCompile("^[0-9a-f]{32}$")
var hostRE = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")

func Empty() Panel {
	return Panel{Revision: strings.Repeat("0", 32), State: "disabled", Settings: Settings{Config: Config{ClientID: "b5-router", TopicPrefix: "debian-router/b5", IntervalSeconds: 30}}}
}

func (s Settings) transport() (*tls.Config, bool) {
	if _, err := validateConfig(s.Config); err != nil || len(s.Broker) > 280 || len(s.CA) > 4096 || strings.Contains(s.Broker, "#") || strings.Split(s.TopicPrefix, "/")[0] == "homeassistant" {
		return nil, false
	}
	u, _ := url.Parse(s.Broker)
	host := u.Hostname()
	addr, err := netip.ParseAddr(host)
	if err == nil {
		if !addr.IsGlobalUnicast() || addr.Zone() != "" || addr.Is4In6() {
			return nil, false
		}
	} else if !hostRE.MatchString(host) || strings.EqualFold(host, "localhost") {
		return nil, false
	}
	if u.Scheme == "mqtt" {
		return &tls.Config{MinVersion: tls.VersionTLS12}, s.PlainLAN && addr.IsPrivate() && u.Port() == "1883" && s.CA == ""
	}
	if s.PlainLAN || u.Port() != "8883" && u.Port() != "8884" {
		return nil, false
	}
	t := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host}
	if s.CA != "" {
		if !strings.HasPrefix(s.CA, "-----BEGIN CERTIFICATE-----") || strings.Count(s.CA, "-----BEGIN") != 1 {
			return nil, false
		}
		b, rest := pem.Decode([]byte(s.CA))
		if b == nil || b.Type != "CERTIFICATE" || len(b.Headers) != 0 || len(strings.TrimSpace(string(rest))) != 0 {
			return nil, false
		}
		cert, e := x509.ParseCertificate(b.Bytes)
		if e != nil || !cert.IsCA {
			return nil, false
		}
		t.RootCAs = x509.NewCertPool()
		t.RootCAs.AddCert(cert)
	}
	return t, true
}

func (c Change) Valid() bool {
	if !revisionRE.MatchString(c.Revision) {
		return false
	}
	if _, ok := c.Settings.transport(); !ok {
		return false
	}
	if s := c.Credentials; s != nil {
		return len(s.Username) > 0 && len(s.Username) <= 128 && len(s.Password) > 0 && len(s.Password) <= 512 && !strings.ContainsAny(s.Username+s.Password, "\x00\r\n")
	}
	return true
}

func dial(ctx context.Context, u *url.URL, opts paho.ClientOptions) (net.Conn, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	for _, a := range ips {
		a = a.Unmap()
		if !a.IsGlobalUnicast() || u.Scheme == "tcp" && !a.IsPrivate() {
			continue
		}
		dest := net.JoinHostPort(a.String(), u.Port())
		var conn net.Conn
		if u.Scheme == "ssl" {
			td := tls.Dialer{NetDialer: &d, Config: opts.TLSConfig}
			conn, err = td.DialContext(ctx, "tcp", dest)
		} else if u.Scheme == "tcp" {
			conn, err = d.DialContext(ctx, "tcp", dest)
		} else {
			break
		}
		if err == nil {
			return conn, nil
		}
	}
	return nil, errors.New("broker unavailable")
}

func open(ctx context.Context) paho.OpenConnectionFunc {
	return func(u *url.URL, opts paho.ClientOptions) (net.Conn, error) {
		attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		return dial(attempt, u, opts)
	}
}

// Probe uses a fresh ID without a will, subscriptions or publications.
func probe(s Settings, credentials Credentials) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
	defer cancel()
	t, ok := s.transport()
	if !ok {
		return false
	}
	opts := options(s.Config, credentials, t).SetClientID("check-" + managed.Revision()[:16]).SetConnectTimeout(3 * time.Second).SetCustomOpenConnectionFn(open(ctx))
	client := paho.NewClient(opts)
	defer client.Disconnect(0)
	return await(ctx, client.Connect()) == nil
}

type manager struct {
	dir    string
	cfg    saved
	auth   Credentials
	mu     sync.Mutex
	state  string
	last   *time.Time
	cancel context.CancelFunc
	done   chan struct{}
}

func (m *manager) load() error {
	var cfg saved
	err := managed.Load(filepath.Join(m.dir, "settings.json"), &cfg)
	if errors.Is(err, os.ErrNotExist) {
		p := Empty()
		m.cfg = saved{Revision: p.Revision, Settings: p.Settings}
		return nil
	}
	if err != nil || !revisionRE.MatchString(cfg.Key) {
		return errors.New("invalid MQTT settings")
	}
	var s Secret
	if managed.Load(filepath.Join(m.dir, "secret-"+cfg.Key), &s) != nil || !(Change{Revision: cfg.Revision, Settings: cfg.Settings, Credentials: &s}).Valid() {
		return errors.New("invalid MQTT account")
	}
	m.cfg = cfg
	m.auth = Credentials{s.Username, s.Password}
	return nil
}
func (m *manager) report(state string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state = state
	if state == "online" {
		now := time.Now().UTC()
		m.last = &now
	}
}
func (m *manager) panel() Panel {
	m.mu.Lock()
	defer m.mu.Unlock()
	return Panel{Revision: m.cfg.Revision, Settings: m.cfg.Settings, State: m.state, Configured: m.cfg.Key != "", Published: m.last}
}
func (m *manager) start(ctx context.Context) {
	m.report("disabled")
	if !m.cfg.Settings.Enabled {
		return
	}
	t, _ := m.cfg.Settings.transport()
	child, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	m.done = make(chan struct{})
	m.report("connecting")
	go func() { defer close(m.done); run(child, m.cfg.Settings.Config, m.auth, t, m.report) }()
}
func (m *manager) stop() {
	if m.cancel != nil {
		m.cancel()
		<-m.done
		m.cancel = nil
	}
}

func (m *manager) apply(ctx context.Context, c Change) Panel {
	if !c.Valid() {
		return Panel{Error: "invalid_settings"}
	}
	if c.Revision != m.cfg.Revision {
		return Panel{Error: "settings_changed"}
	}
	s := c.Settings
	auth := m.auth
	if c.Credentials != nil {
		auth = Credentials{c.Credentials.Username, c.Credentials.Password}
	} else if m.cfg.Key == "" || s.Broker != m.cfg.Settings.Broker || s.CA != m.cfg.Settings.CA {
		return Panel{Error: "credentials_required"}
	}
	if (c.Test || s.Enabled) && !probe(s, auth) {
		return Panel{Error: "mqtt_test_failed"}
	}
	if c.Test {
		p := m.panel()
		p.Tested = true
		return p
	}
	next := saved{Revision: managed.Revision(), Settings: s, Key: m.cfg.Key}
	if c.Credentials != nil {
		next.Key = managed.Revision()
		if managed.Save(m.dir, "secret-"+next.Key, c.Credentials) != nil {
			return Panel{Error: "save_failed"}
		}
	}
	before, oldAuth := m.cfg, m.auth
	// Save only fails before the atomic rename. Keep the current publisher
	// alive in that case, even if the filesystem has no space for a rollback.
	if managed.Save(m.dir, "settings.json", next) != nil {
		if next.Key != before.Key {
			os.Remove(filepath.Join(m.dir, "secret-"+next.Key))
		}
		return Panel{Error: "save_failed"}
	}
	m.stop()
	if m.load() != nil || m.cfg != next {
		var restoreErr error
		if before.Key != "" {
			restoreErr = managed.Save(m.dir, "settings.json", before)
		} else {
			restoreErr = os.Remove(filepath.Join(m.dir, "settings.json"))
			if errors.Is(restoreErr, os.ErrNotExist) {
				restoreErr = nil
			}
		}
		m.cfg, m.auth = before, oldAuth
		if restoreErr != nil {
			m.report("restore_failed")
			return Panel{Error: "restore_failed"}
		}
		if next.Key != before.Key {
			os.Remove(filepath.Join(m.dir, "secret-"+next.Key))
		}
		m.start(ctx)
		return Panel{Error: "save_failed"}
	}
	if before.Key != "" && before.Key != next.Key {
		os.Remove(filepath.Join(m.dir, "secret-"+before.Key))
	}
	m.last = nil
	m.start(ctx)
	return m.panel()
}

func Serve(ctx context.Context, dir, runDir string) error {
	m := manager{dir: dir}
	if err := m.load(); err != nil {
		return err
	}
	m.start(ctx)
	defer m.stop()
	return managed.Serve(ctx, runDir, func(c *Change) any {
		if c == nil {
			return m.panel()
		}
		return m.apply(ctx, *c)
	})
}
