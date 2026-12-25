package privilegedagent

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/ASSever/debian-router-b5-2840/backend/internal/serial"
	"golang.org/x/sys/unix"
)

type SerialProbe struct {
	Port      string `json:"port"`
	Confirmed bool   `json:"confirmed"`
}

func (q SerialProbe) Valid() bool { return q.Confirmed && serial.Allowed(q.Port) }

type SerialReport struct {
	Ports  []serial.Port `json:"ports,omitempty"`
	Result string        `json:"result,omitempty"`
}

var serialGate struct {
	sync.Mutex
	next time.Time
}

// The client half-closes its write side after the request. POLLHUP, unlike
// POLLRDHUP, signals that it has also stopped waiting for the result.
func disconnected(c *net.UnixConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return true
	}
	closed := true
	err = raw.Control(func(fd uintptr) {
		p := []unix.PollFd{{Fd: int32(fd)}}
		n, e := unix.Poll(p, 0)
		closed = e != nil || n != 0
	})
	return err != nil || closed
}

func serialRequest(c *net.UnixConn, r Request) Response {
	if r == (Request{Operation: "serial-list"}) {
		ports, err := serial.Inventory()
		if err != nil {
			return Response{Error: "unavailable"}
		}
		return Response{Serial: &SerialReport{Ports: ports}}
	}
	if r.Serial == nil || !r.Serial.Valid() || r != (Request{Operation: "serial-loopback", Serial: r.Serial}) {
		return Response{Error: "invalid_request"}
	}
	if !serialGate.TryLock() {
		return Response{Error: "busy"}
	}
	defer serialGate.Unlock()
	if time.Now().Before(serialGate.next) {
		return Response{Error: "rate_limit"}
	}
	if disconnected(c) {
		return Response{Error: "cancelled"}
	}
	serialGate.next = time.Now().Add(2 * time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if disconnected(c) {
					cancel()
					return
				}
			}
		}
	}()
	return Response{Serial: &SerialReport{Result: serial.Loopback(ctx, r.Serial.Port)}}
}
