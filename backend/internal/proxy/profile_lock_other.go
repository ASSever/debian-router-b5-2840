//go:build !linux

package proxy

import "context"

func WithSnapshotRead(func() error) error { return ErrProfileUnavailable }

func lockProfiles(context.Context, string) (func(), error) { return func() {}, nil }
func lockFile(context.Context, string) (func(), error)     { return func() {}, nil }
