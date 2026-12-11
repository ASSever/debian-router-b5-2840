//go:build !linux

package roles

import "os"

func trustedOwner(os.FileInfo) bool { return true }
