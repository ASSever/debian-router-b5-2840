//go:build !linux

package network

func deviceClockSynced() bool { return false }
