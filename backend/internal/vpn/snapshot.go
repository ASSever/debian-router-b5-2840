package vpn

import "encoding/json"

// SnapshotConfiguration returns the selected profiles even when stopped. Never encode
// state, clientState, key material, previous generations or export secrets.
func SnapshotConfiguration() ([]byte, error) {
	s, err := current(root)
	if err != nil {
		return nil, err
	}
	c, err := currentClient()
	if err != nil {
		return nil, err
	}
	return profileReference(s, c)
}

func profileReference(s state, c clientState) ([]byte, error) {
	var remote string
	if c.Config != "" {
		_, keys, err := parseClient(c.Config, c.Profile.Selected)
		if err != nil {
			return nil, err
		}
		remote = keys.remote.String()
	}
	return json.Marshal(struct {
		Server         *Server       `json:"server,omitempty"`
		Peers          []Peer        `json:"peers,omitempty"`
		Client         ClientProfile `json:"client"`
		ServerRevision string        `json:"server_revision"`
		ClientRevision string        `json:"client_revision"`
		RemotePublic   string        `json:"remote_public,omitempty"`
	}{s.Server, s.Peers, c.Profile, s.Revision, c.Revision, remote})
}
