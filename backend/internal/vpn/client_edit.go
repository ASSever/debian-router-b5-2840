package vpn

import (
	"os"
	"strings"
	"syscall"
)

func privateClientDir(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode() != os.ModeDir|0700 {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

func privateClientFile(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && st.Nlink == 1 && fi.Mode() == 0600 && fi.Size() <= 65536
}

// editClient never accepts a replacement identity or peer. Keep the original
// file including comments and line endings for selection-only edits.
func (c clientState) editClient(r Request) (string, Selection, error) {
	sel := c.Profile.Selected
	if c.Config == "" || r != (Request{Action: "client-edit", Revision: c.Revision, Selection: r.Selection,
		PSKAction: r.PSKAction, PSK: r.PSK, Confirm: r.Confirm}) {
		return "", sel, invalid
	}
	if r.Selection != nil {
		sel = *r.Selection
	}
	fields, err := profileFields(c.Config)
	if err != nil {
		return "", sel, stale
	}
	old := fields["PresharedKey"]
	switch r.PSKAction {
	case "keep":
		if r.PSK != "" || r.Confirm {
			return "", sel, invalid
		}
		return c.Config, sel, nil
	case "set":
		if !r.Confirm || !validKey(r.PSK) || old.value == r.PSK {
			return "", sel, invalid
		}
	case "remove":
		if !r.Confirm || r.PSK != "" || old.line == 0 {
			return "", sel, invalid
		}
	default:
		return "", sel, invalid
	}
	// A validated file ends in the single [Peer] section. Do not replace
	// substrings in comments or in other keys with the same value.
	lines := strings.Split(c.Config, "\n")
	if old.line != 0 {
		lines = append(lines[:old.line-1], lines[old.line:]...)
	}
	if r.PSKAction == "set" {
		lines = append(lines, "PresharedKey = "+r.PSK)
	}
	return strings.Join(lines, "\n"), sel, nil
}

// A full-file import has no authority to remove or rotate an existing PSK.
// Changing that secret is a separate, confirmed operation on the same peer.
func (c clientState) replacement(r Request) (clientState, error) {
	var config string
	var sel Selection
	switch r.Action {
	case "client-import":
		if r.Selection == nil || r != (Request{Action: r.Action, Revision: r.Revision, Config: r.Config, Selection: r.Selection}) {
			return clientState{}, invalid
		}
		config, sel = r.Config, *r.Selection
	case "client-edit":
		var err error
		config, sel, err = c.editClient(r)
		if err != nil {
			return clientState{}, err
		}
	default:
		return clientState{}, invalid
	}
	p, keys, err := parseClient(config, sel)
	if err != nil {
		return clientState{}, err
	}
	if c.Config != "" && r.Action == "client-import" {
		_, current, err := parseClient(c.Config, c.Profile.Selected)
		if err != nil || current.hasPSK() && current.psk != keys.psk {
			return clientState{}, conflict
		}
	}
	return clientState{Config: config, Profile: p, Previous: c.Revision}, nil
}
