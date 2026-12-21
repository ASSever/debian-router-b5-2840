package vpn

import "encoding/json"

// SnapshotConfiguration returns only the active configuration. Never encode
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
	return json.Marshal(struct {
		Server         *Server       `json:"server,omitempty"`
		Peers          []Peer        `json:"peers,omitempty"`
		Client         ClientProfile `json:"client"`
		ServerRevision string        `json:"server_revision"`
		ClientRevision string        `json:"client_revision"`
	}{s.Server, s.Peers, c.Profile, s.Revision, c.Revision})
}
