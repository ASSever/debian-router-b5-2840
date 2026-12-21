package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/admin"
	"github.com/ASSever/debian-router-b5-2840/backend/internal/network"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type lanBundle struct{ Chain, Key, Root []byte }

type lanIdentity struct {
	source  *lanBundle
	pair    tls.Certificate
	id      string
	expires time.Time
}

type lanCertificates struct {
	mu                               sync.Mutex
	file                             string
	original, current, staged, trial *lanIdentity
	invalid                          bool
	until                            time.Time
	started                          time.Time
	ports                            map[string]bool
}

func identity(pair tls.Certificate, source *lanBundle) (*lanIdentity, error) {
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.VerifyHostname(network.LANHostname) != nil {
		return nil, os.ErrInvalid
	}
	pair.Leaf = leaf
	return &lanIdentity{source: source, pair: pair, id: fmt.Sprintf("%x", sha256.Sum256(leaf.Raw)), expires: leaf.NotAfter}, nil
}

func (b *lanBundle) validate() (*lanIdentity, error) {
	if b == nil {
		return nil, os.ErrInvalid
	}
	pair, err := tls.X509KeyPair(b.Chain, b.Key)
	if err != nil {
		return nil, os.ErrInvalid
	}
	item, err := identity(pair, b)
	if err != nil || item.pair.Leaf.IsCA {
		return nil, os.ErrInvalid
	}
	exact := false
	for _, name := range item.pair.Leaf.DNSNames {
		if strings.EqualFold(name, network.LANHostname) {
			exact = true
		}
	}
	root, tail := pem.Decode(b.Root)
	if !exact || root == nil || root.Type != "CERTIFICATE" || len(strings.TrimSpace(string(tail))) > 0 {
		return nil, os.ErrInvalid
	}
	ca, err := x509.ParseCertificate(root.Bytes)
	if err != nil || !ca.IsCA || ca.CheckSignatureFrom(ca) != nil {
		return nil, os.ErrInvalid
	}
	roots, chain := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(ca)
	for _, raw := range pair.Certificate[1:] {
		issuer, e := x509.ParseCertificate(raw)
		if e != nil {
			return nil, os.ErrInvalid
		}
		chain.AddCert(issuer)
	}
	_, err = item.pair.Leaf.Verify(x509.VerifyOptions{DNSName: network.LANHostname, Roots: roots, Intermediates: chain})
	if err != nil {
		return nil, os.ErrInvalid
	}
	return item, nil
}

func privateInput(path string, limit int64) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || (st.Mode().Perm()&0077 != 0 && !(filepath.Dir(path) == "/run/credentials/debian-router-api.service" && serviceCredential(path, st))) || st.Size() < 1 || st.Size() > limit {
		return nil, os.ErrInvalid
	}
	return os.ReadFile(path)
}

func stagedLAN(dir string) (*lanIdentity, error) {
	b := new(lanBundle)
	for name, target := range map[string]*[]byte{"lan.crt": &b.Chain, "lan.key": &b.Key, "lan.ca": &b.Root} {
		data, err := privateInput(filepath.Join(dir, name), 65536)
		if err != nil {
			return nil, err
		}
		*target = data
	}
	return b.validate()
}

func readIdentity(file string) (*lanIdentity, error) {
	data, err := privateInput(file, 300000)
	if err != nil {
		return nil, err
	}
	var b lanBundle
	if json.Unmarshal(data, &b) != nil {
		return nil, os.ErrInvalid
	}
	return b.validate()
}

func openLANCertificates(state string) (*lanCertificates, error) {
	_, _, pair, err := loadLANTLSCertificate(state)
	if err != nil {
		return nil, err
	}
	first, err := identity(pair, nil)
	if err != nil {
		return nil, err
	}
	c := &lanCertificates{file: filepath.Join(state, "tls-lan", "active.json"), original: first, current: first, ports: map[string]bool{}}
	if saved, e := readIdentity(c.file); e == nil {
		c.current = saved
	} else if !os.IsNotExist(e) {
		c.invalid = true
	}
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir == "/run/credentials/debian-router-api.service" {
		c.staged, err = stagedLAN(dir)
		if err != nil {
			c.invalid = true
		}
	}
	return c, nil
}

// Only a confirmed identity reaches disk. A process restart cancels a trial.
func (c *lanCertificates) persist() error {
	next := c.trial
	if next == c.original {
		if err := os.Remove(c.file); err != nil && !os.IsNotExist(err) {
			return err
		}
	} else {
		data, err := json.Marshal(next.source)
		if err != nil {
			return err
		}
		f, err := os.CreateTemp(filepath.Dir(c.file), ".rotation-")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		_, err = f.Write(data)
		if err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			return os.ErrInvalid
		}
		actual, err := readIdentity(f.Name())
		if err != nil || actual.id != next.id {
			return os.ErrInvalid
		}
		if err = os.Rename(f.Name(), c.file); err != nil {
			return err
		}
	}
	c.current = next
	c.trial = nil
	return nil
}

func (c *lanCertificates) active() *lanIdentity {
	if c.trial != nil && time.Now().Before(c.until) {
		return c.trial
	}
	c.trial = nil
	return c.current
}

func (c *lanCertificates) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return &c.active().pair, nil
}

type acceptedLAN struct{}

func (c *lanCertificates) change(action string, r *http.Request) int {
	switch action {
	case "cancel":
		if c.trial == nil {
			return 409
		}
		c.trial = nil
	case "confirm":
		start, ok := r.Context().Value(acceptedLAN{}).(time.Time)
		if c.trial == nil || !time.Now().Before(c.until) || !ok || !start.After(c.started) || r.TLS == nil || r.TLS.ServerName != network.LANHostname {
			return 409
		}
		if c.persist() != nil {
			return 503
		}
	case "import", "original":
		if c.trial != nil {
			return 409
		}
		next := c.staged
		if action == "original" {
			next = c.original
		}
		if next == nil || next.id == c.current.id || !next.expires.After(time.Now().Add(2*time.Minute)) {
			return 409
		}
		if next.source != nil {
			if _, err := next.source.validate(); err != nil {
				return 409
			}
		}
		c.trial = next
		c.started = time.Now()
		c.until = c.started.Add(2 * time.Minute)
	default:
		return 400
	}
	return 200
}

func (a *api) lanCertificate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.authorizeAdministrator(w, r) {
		return
	}
	fail := func(status int) { writeJSON(w, status, map[string]string{"error": "lan_tls_rejected"}) }
	if r.URL.RawQuery != "" {
		fail(400)
		return
	}
	var input struct {
		Action, Revision, Password, Fingerprint string
		Confirm                                 bool
	}
	if r.Method == "POST" {
		if !a.authorizeNetworkMutation(w, r) {
			return
		}
		if decodeLimitedJSON(w, r, &input, 2048) != nil || !input.Confirm {
			fail(400)
			return
		}
		if !a.admitPasswordCheck(w, r, 1) {
			return
		}
		_, err := admin.Verify(r.Context(), a.db, input.Password)
		a.passwords.release()
		if err != nil {
			fail(403)
			return
		}
		if !a.authorizeAdministrator(w, r) {
			return
		}
	}
	c := a.lanTLS
	if c == nil {
		fail(503)
		return
	}
	c.mu.Lock()
	locked := true
	defer func() {
		if locked {
			c.mu.Unlock()
		}
	}()
	item := c.active()
	revision := func() string {
		return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprint(c.current.id, item.id, c.started.UnixNano(), c.stagedID()))))
	}
	if r.Method == "POST" {
		if input.Revision != revision() {
			fail(409)
			return
		}
		if input.Action == "confirm" && !strings.EqualFold(strings.ReplaceAll(input.Fingerprint, ":", ""), item.id) {
			fail(409)
			return
		}
		if status := c.change(input.Action, r); status != 200 {
			fail(status)
			return
		}
		item = c.active()
	}
	if r.URL.Path == "/api/lan-tls/certificate" {
		locked = false
		c.mu.Unlock()
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Content-Disposition", "attachment; filename=router-lan.crt")
		_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: item.pair.Certificate[0]})
		return
	}
	result := map[string]any{"name": network.LANHostname, "fingerprint": item.id, "expires": item.expires, "expired": !time.Now().Before(item.expires), "original": item == c.original, "revision": revision(), "invalid": c.invalid, "staged": c.stagedID(), "https443": c.ports["tcp4:443"], "ipv6": c.ports["tcp6:8443"], "https8443": c.ports["tcp4:8443"]}
	if c.trial != nil {
		result["deadline"] = c.until
	}
	locked = false
	c.mu.Unlock()
	writeJSON(w, 200, result)
}

func (c *lanCertificates) stagedID() string {
	if c.staged != nil {
		return c.staged.id
	}
	return ""
}
