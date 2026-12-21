package ddns

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/managed"
)

type savedProfile struct {
	Profile
	Key string
}
type settings struct {
	Revision string
	Profiles []savedProfile
}
type manager struct {
	mu      sync.Mutex
	dir     string
	cfg     settings
	results map[string]Status
	stop    context.CancelFunc
	done    chan struct{}
}

func (m *manager) secret(key string) (Secret, error) {
	var s Secret
	if !keyPattern.MatchString(key) {
		return s, errors.New("invalid key")
	}
	err := managed.Load(filepath.Join(m.dir, "secret-"+key), &s)
	return s, err
}

func (m *manager) read() (settings, error) {
	var saved settings
	err := managed.Load(filepath.Join(m.dir, "profiles.json"), &saved)
	if errors.Is(err, os.ErrNotExist) {
		return settings{Revision: Initial}, nil
	}
	if err != nil || !keyPattern.MatchString(saved.Revision) || len(saved.Profiles) > 6 {
		return settings{}, errors.New("invalid profiles")
	}
	for _, p := range saved.Profiles {
		if !p.valid() || p.Enabled && p.Key == "" {
			return settings{}, errors.New("invalid profile")
		}
		if p.Key != "" {
			s, e := m.secret(p.Key)
			if e != nil || !(Change{Revision: saved.Revision, Profile: p.Profile, Credentials: &s}).Valid() {
				return settings{}, errors.New("invalid credentials")
			}
		}
	}
	return saved, nil
}

func (m *manager) apply(c Change) string {
	if !c.Valid() {
		return "invalid_settings"
	}
	if c.Revision != m.cfg.Revision {
		return "settings_changed"
	}
	p := savedProfile{Profile: c.Profile}
	next := settings{Revision: managed.Revision()}
	found := false
	for _, old := range m.cfg.Profiles {
		if old.ID == p.ID {
			found = true
			if old.Endpoint == p.Endpoint {
				p.Key = old.Key
			}
			continue
		}
		if !c.Delete && old.Record == p.Record && old.Type == p.Type {
			return "duplicate_record"
		}
		next.Profiles = append(next.Profiles, old)
	}
	if c.Delete && !found {
		return "settings_changed"
	}
	if !c.Delete {
		if len(next.Profiles) >= 6 {
			return "profile_limit"
		}
		if c.Credentials != nil {
			p.Key = managed.Revision()
			if managed.Save(m.dir, "secret-"+p.Key, c.Credentials) != nil {
				return "save_failed"
			}
		} else if p.Enabled && p.Key == "" {
			return "credentials_required"
		}
		next.Profiles = append(next.Profiles, p)
	}
	if managed.Save(m.dir, "profiles.json", next) != nil {
		if c.Credentials != nil {
			os.Remove(filepath.Join(m.dir, "secret-"+p.Key))
		}
		return "save_failed"
	}
	actual, err := m.read()
	if err != nil || actual.Revision != next.Revision {
		if managed.Save(m.dir, "profiles.json", m.cfg) != nil {
			return "restore_failed"
		}
		return "save_failed"
	}
	for _, old := range m.cfg.Profiles {
		if old.ID == p.ID && old.Key != "" && (c.Delete || p.Key != old.Key) {
			os.Remove(filepath.Join(m.dir, "secret-"+old.Key))
		}
	}
	if c.Delete {
		dir := filepath.Join(m.dir, "state-"+p.ID)
		os.Remove(filepath.Join(dir, "status.json"))
		os.Remove(dir)
	}
	if !c.Delete && c.Credentials != nil {
		dir := filepath.Join(m.dir, "state-"+p.ID)
		if status, e := ReadStatus(dir); e == nil && status.RequiresRestart {
			status.RequiresRestart = false
			_ = saveStatus(dir, status)
		}
	}
	m.cfg = actual
	return ""
}

func (m *manager) panel() Panel {
	result := Empty()
	result.Revision = m.cfg.Revision
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range m.cfg.Profiles {
		status := m.results[p.ID]
		if !p.Enabled {
			status.Result = "disabled"
		} else if status.Result == "" {
			status.Result = "pending"
		}
		status.ConfigID = ""
		result.Rows = append(result.Rows, Row{p.Profile, p.Key != "", status})
	}
	return result
}

func (m *manager) start(parent context.Context) {
	ctx, stop := context.WithCancel(parent)
	m.stop = stop
	m.done = make(chan struct{})
	m.results = map[string]Status{}
	var wg sync.WaitGroup
	for _, p := range m.cfg.Profiles {
		if !p.Enabled {
			continue
		}
		wg.Add(1)
		go func() { defer wg.Done(); m.worker(ctx, p) }()
	}
	go func() { wg.Wait(); close(m.done) }()
}

func (m *manager) worker(ctx context.Context, p savedProfile) {
	s, err := m.secret(p.Key)
	if err != nil {
		return
	}
	dir := filepath.Join(m.dir, "state-"+p.ID)
	if os.MkdirAll(dir, 0700) != nil {
		return
	}
	status, err := ReadStatus(dir)
	identity := p.Endpoint + "|" + p.Record + "|" + p.Type
	if err != nil || status.ConfigID != identity {
		status = Status{ConfigID: identity, Record: p.Record}
	}
	if status.Error == "state_write_failed" {
		status.RequiresRestart = false
	}
	u := profileUpdater(p.Profile, s)
	defer u.client.CloseIdleConnections()
	for ctx.Err() == nil {
		m.mu.Lock()
		m.results[p.ID] = status
		m.mu.Unlock()
		if status.RequiresRestart {
			return
		}
		due := status.CheckedAt.Add(time.Duration(p.IntervalSeconds) * time.Second)
		if status.RetryAt != nil && status.RetryAt.After(due) {
			due = *status.RetryAt
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(due)):
		}
		status = u.check(ctx, status, time.Now().UTC())
		if ctx.Err() != nil {
			return
		}
		if saveStatus(dir, status) != nil {
			status.Error = "state_write_failed"
			status.Result = "error"
			status.RequiresRestart = true
		}
	}
}

// ServeProfiles keeps the private credential files and provider traffic inside the sandbox.
func ServeProfiles(ctx context.Context, dir, run string) error {
	m := manager{dir: dir}
	var err error
	if m.cfg, err = m.read(); err != nil {
		return err
	}
	m.start(ctx)
	defer func() { m.stop(); <-m.done }()
	return managed.Serve(ctx, run, func(c *Change) any {
		if c == nil {
			return m.panel()
		}
		if c.Revision != m.cfg.Revision {
			return Panel{Error: "settings_changed"}
		}
		m.stop()
		<-m.done
		code := m.apply(*c)
		m.start(ctx)
		if code != "" {
			return Panel{Error: code}
		}
		return m.panel()
	})
}
