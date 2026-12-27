package ddns

import (
	"bytes"
	"encoding/json"
	"errors"
)

// Transfer holds only the current, selected account for each named profile.
// It has no local key names, deletion operations, grants or updater state.
type Transfer struct {
	Revision string
	Profiles []Profile
	Accounts map[string]Secret
}

func CaptureTransfer(read func(string) ([]byte, error)) (Transfer, error) {
	var current settings
	raw, err := read("profiles.json")
	if err != nil || json.Unmarshal(raw, &current) != nil {
		return Transfer{}, errors.New("DDNS source unavailable")
	}
	t := Transfer{Revision: current.Revision, Accounts: map[string]Secret{}}
	if current.Profiles != nil {
		t.Profiles = make([]Profile, 0, len(current.Profiles))
	}
	for _, p := range current.Profiles {
		t.Profiles = append(t.Profiles, p.Profile)
		if !p.Enabled {
			continue
		}
		if !keyPattern.MatchString(p.Key) {
			return Transfer{}, errors.New("DDNS reference unavailable")
		}
		raw, err = read("secret-" + p.Key)
		var s Secret
		if err != nil || json.Unmarshal(raw, &s) != nil {
			return Transfer{}, errors.New("DDNS secret unavailable")
		}
		t.Accounts[p.ID] = s
	}
	return t, nil
}

// Recover converts the sealed records into owner-validated changes. They are
// staged disabled. Network activation needs a separate transaction.
func (t Transfer) Recover(reference []byte) ([]Change, error) {
	public, _ := json.Marshal(struct {
		Revision string
		Profiles []Profile
	}{t.Revision, t.Profiles})
	invalid := errors.New("unusable DDNS transfer")
	if !bytes.Equal(public, reference) || !keyPattern.MatchString(t.Revision) || len(t.Profiles) > 6 {
		return nil, invalid
	}
	seen := map[string]bool{}
	matched := 0
	var changes []Change
	for _, profile := range t.Profiles {
		if seen[profile.ID] {
			return nil, invalid
		}
		seen[profile.ID] = true
		c := Change{Revision: t.Revision, Profile: profile}
		if s, ok := t.Accounts[profile.ID]; ok {
			if !profile.Enabled {
				return nil, invalid
			}
			c.Credentials = &s
			matched++
		} else if profile.Enabled {
			return nil, invalid
		}
		if !c.Valid() {
			return nil, invalid
		}
		c.Profile.Enabled = false
		changes = append(changes, c)
	}
	if matched != len(t.Accounts) {
		return nil, invalid
	}
	return changes, nil
}
