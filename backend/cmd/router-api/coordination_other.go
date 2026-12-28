//go:build !linux

package main

import (
	"errors"
	"io"
)

func runRehearsal([]string, io.Writer) error {
	return errors.New("configuration rehearsal requires Linux")
}
