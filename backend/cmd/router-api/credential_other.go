//go:build !linux

package main

import "os"

func serviceCredential(string, os.FileInfo) bool { return false }
