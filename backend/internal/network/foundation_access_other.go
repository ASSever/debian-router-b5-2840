//go:build !linux

package network

import "os"

func inheritJournalGroup(*os.File, string) error { return nil }

func (m *StaticWANManager) restoreRoleAccess(record roleChangeRecord) error {
	if len(record.Access) != 0 {
		return ErrRoleExternalProfile
	}
	return nil
}
