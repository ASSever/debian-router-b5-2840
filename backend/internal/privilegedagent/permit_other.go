//go:build !linux

package privilegedagent

import "os"

func openRegular(root *os.Root, name string) (*os.File, error) { return root.Open(name) }
func sameBackupFile(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime() == b.ModTime()
}
func singleRootFile(os.FileInfo) bool { return false }

func rootOwned(st os.FileInfo) bool { return false }
