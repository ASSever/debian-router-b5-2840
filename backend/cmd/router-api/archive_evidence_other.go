//go:build !linux

package main

import (
	"context"
	"database/sql"
	"os"
)

func snapshotSchedule(dir string) (archiveSchedule, error)      { return loadSchedule(dir) }
func ownedArchive(st os.FileInfo) bool                          { return st.Mode() == 0600 }
func ownedArchiveDir(st os.FileInfo) bool                       { return st.Mode() == os.ModeDir|0700 }
func ownedCredential(os.FileInfo) bool                          { return false }
func backupAvailable(string) *uint64                            { return nil }
func transferAuthorized(context.Context, *sql.DB, string) error { return errInvalidArchive }
