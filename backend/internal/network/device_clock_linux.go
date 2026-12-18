package network

import "golang.org/x/sys/unix"

func deviceClockSynced() bool {
	var clock unix.Timex
	state, err := unix.Adjtimex(&clock)
	return err == nil && state != unix.TIME_ERROR && clock.Status&unix.STA_UNSYNC == 0
}
