//go:build !linux

package network

func ReadLANDHCPLeaseFile() (LANDHCPLeases, error) {
	return LANDHCPLeases{}, ErrLANDHCPLeasesUnavailable
}
