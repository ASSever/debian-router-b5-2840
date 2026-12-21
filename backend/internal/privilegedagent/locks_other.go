//go:build !linux

package privilegedagent

func packageLocks() *bool { return nil }
