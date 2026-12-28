//go:build !linux

package network

import "os"

func hostsOwner(os.FileInfo) bool { return false }
