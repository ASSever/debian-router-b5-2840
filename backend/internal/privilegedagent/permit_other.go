//go:build !linux

package privilegedagent

import "os"

func rootOwned(st os.FileInfo) bool { return false }
