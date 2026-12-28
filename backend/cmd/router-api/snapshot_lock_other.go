//go:build !linux

package main

// Non-Linux builds support only the in-process HTTP tests.
func lockState(string, bool) (func(), error) { return func() {}, nil }
func stateBarrier(bool) (func(), error)      { return func() {}, nil }
