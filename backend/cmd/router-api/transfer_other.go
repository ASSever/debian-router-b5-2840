//go:build !linux

package main

import "io"

func runTransfer([]string, io.Reader) error { return errInvalidArchive }
