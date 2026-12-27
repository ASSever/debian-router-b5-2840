package mqtt

import (
	"bytes"
	"encoding/json"
	"errors"
)

type Transfer struct {
	Revision string
	Settings Settings
	Account  Secret
}

func CaptureTransfer(read func(string) ([]byte, error)) (Transfer, error) {
	var current saved
	raw, err := read("settings.json")
	if err != nil || json.Unmarshal(raw, &current) != nil || !current.Settings.Enabled || !revisionRE.MatchString(current.Key) {
		return Transfer{}, errors.New("MQTT reference unavailable")
	}
	t := Transfer{Revision: current.Revision, Settings: current.Settings}
	raw, err = read("secret-" + current.Key)
	if err != nil || json.Unmarshal(raw, &t.Account) != nil {
		return Transfer{}, errors.New("MQTT secret unavailable")
	}
	return t, nil
}

func (t Transfer) Recover(reference []byte) (Change, error) {
	public, _ := json.Marshal(struct {
		Revision string
		Settings Settings
	}{t.Revision, t.Settings})
	c := Change{Revision: t.Revision, Settings: t.Settings, Credentials: &t.Account}
	if !bytes.Equal(public, reference) || !t.Settings.Enabled || !c.Valid() {
		return Change{}, errors.New("unusable MQTT transfer")
	}
	c.Settings.Enabled = false
	return c, nil
}
