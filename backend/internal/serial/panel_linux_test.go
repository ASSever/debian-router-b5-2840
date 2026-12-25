package serial

import (
	"context"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestBoundedProbe(t *testing.T) {
	for _, want := range []string{"matched", "mismatch", "timeout", "cancelled", "busy", "reserved"} {
		t.Run(want, func(t *testing.T) {
			master, slave, path, before := terminalPair(t)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			var guard func(int) error
			if want == "busy" {
				if err := unix.Flock(slave, unix.LOCK_EX|unix.LOCK_NB); err != nil {
					t.Fatal(err)
				}
			}
			if want == "reserved" {
				guard = func(int) error { return errReserved }
			}
			peer := make(chan error, 1)
			if want == "matched" || want == "mismatch" || want == "cancelled" {
				go func() {
					data := make([]byte, 4)
					err := transfer(ctx, master, unix.POLLIN, data, unix.Read)
					if err == nil && want == "cancelled" {
						cancel()
					} else if err == nil {
						if want == "mismatch" {
							data[2] ^= 1
						}
						err = transfer(ctx, master, unix.POLLOUT, data, unix.Write)
					}
					peer <- err
				}()
			} else {
				peer <- nil
			}
			got := probe(ctx, path, guard)
			if err := <-peer; err != nil {
				t.Fatal(err)
			}
			if got != want && !(want == "reserved" && got == "busy") {
				t.Fatalf("got %s", got)
			}
			after, err := unix.IoctlGetTermios(slave, unix.TCGETS)
			if err != nil || *after != before {
				t.Fatal("termios not restored")
			}
			if got == "busy" {
				var one [1]byte
				if n, _ := unix.Read(master, one[:]); n > 0 {
					t.Fatal("unexpected transmission")
				}
			}
			reopened, err := unix.Open(path, unix.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
			if err != nil {
				t.Fatal(err)
			}
			unix.Close(reopened)
		})
	}
}
