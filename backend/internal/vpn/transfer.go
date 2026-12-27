package vpn

import (
	"bytes"
	"encoding/json"
)

// Transfer deliberately excludes the previous generation and all peer
// export keys. A peer can only be provisioned again through its owner.
type Transfer struct {
	ServerKey    string `json:"server_key,omitempty"`
	ClientConfig string `json:"client_config,omitempty"`
}

func CaptureTransfer(reference []byte) (Transfer, error) {
	s, err := current(root)
	if err != nil {
		return Transfer{}, err
	}
	c, err := currentClient()
	if err != nil {
		return Transfer{}, err
	}
	public, err := profileReference(s, c)
	if err != nil || !bytes.Equal(public, reference) {
		return Transfer{}, stale
	}
	return Transfer{ServerKey: s.Key, ClientConfig: c.Config}, nil
}

// Recover checks the same selected profiles as the installed WireGuard
// owner. No kernel changes, previous generations or private peer exports.
func (t Transfer) Recover(reference []byte) error {
	var view struct {
		Server         *Server       `json:"server"`
		Peers          []Peer        `json:"peers"`
		Client         ClientProfile `json:"client"`
		ServerRevision string        `json:"server_revision"`
		ClientRevision string        `json:"client_revision"`
	}
	if json.Unmarshal(reference, &view) != nil {
		return invalid
	}
	s := state{Server: view.Server, Peers: view.Peers, Key: t.ServerKey, Revision: view.ServerRevision}
	c := clientState{Revision: view.ClientRevision, Config: t.ClientConfig, Profile: view.Client}
	if (s.Server != nil) != (s.Key != "") || s.Server == nil && len(s.Peers) > 0 {
		return invalid
	}
	if s.Server != nil {
		if _, err := privateKey(s.Key); err != nil || s.validate() != nil {
			return invalid
		}
	}
	if c.Config != "" {
		p, _, err := parseClient(c.Config, c.Profile.Selected)
		if err != nil || p != c.Profile {
			return invalid
		}
	} else if c.Profile != (ClientProfile{}) {
		return invalid
	}
	public, err := profileReference(s, c)
	if err != nil || !bytes.Equal(public, reference) {
		return invalid
	}
	return nil
}
