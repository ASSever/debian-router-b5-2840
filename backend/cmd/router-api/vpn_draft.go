package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"sync"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/vpn"
)

const vpnPreviewTTL = 60 * time.Second

// One immutable operation per session. The browser only gets a random
// receipt and the public preview. Never persist an import in SQLite.
type vpnDraft struct {
	ticket  string
	expires time.Time
	timer   *time.Timer
	payload []byte
}
type vpnDrafts struct {
	sync.Mutex
	items map[[32]byte]*vpnDraft
}

func (d *vpnDrafts) discardLocked(session [32]byte) {
	if draft := d.items[session]; draft != nil {
		draft.timer.Stop()
		clear(draft.payload)
		delete(d.items, session)
	}
}

func (d *vpnDrafts) forget(session [32]byte) {
	d.Lock()
	defer d.Unlock()
	d.discardLocked(session)
}

func (d *vpnDrafts) prepare(session [32]byte, now time.Time, change vpn.Request) string {
	d.Lock()
	defer d.Unlock()
	if d.items == nil {
		d.items = make(map[[32]byte]*vpnDraft)
	}
	d.discardLocked(session)
	if len(d.items) >= 32 {
		return ""
	}
	data, e := json.Marshal(change)
	if e != nil || len(data) > 12000 {
		clear(data)
		return ""
	}
	ticket := rand.Text()
	draft := &vpnDraft{ticket: ticket, expires: now.Add(vpnPreviewTTL), payload: data}
	draft.timer = time.AfterFunc(vpnPreviewTTL, func() {
		d.Lock()
		defer d.Unlock()
		if d.items[session] == draft {
			d.discardLocked(session)
		}
	})
	d.items[session] = draft
	return ticket
}

func (d *vpnDrafts) take(session [32]byte, now time.Time, ticket string) (vpn.Request, bool) {
	d.Lock()
	defer d.Unlock()
	draft := d.items[session]
	if draft == nil || draft.ticket != ticket {
		return vpn.Request{}, false
	}
	defer d.discardLocked(session)
	var change vpn.Request
	if !now.Before(draft.expires) || json.Unmarshal(draft.payload, &change) != nil {
		return vpn.Request{}, false
	}
	return change, true
}

func (a *api) revokeVPN(cookie string) {
	session := sha256.Sum256([]byte(cookie))
	a.vpnDrafts.forget(session)
	a.vpnGrants.Lock()
	defer a.vpnGrants.Unlock()
	for ticket, permission := range a.vpnGrants.items {
		if permission.grant.Session == session {
			delete(a.vpnGrants.items, ticket)
		}
	}
}
