package metrics

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Read only fixed sysfs names. A missing statistic stays distinct from zero.
func linkCounters(dir string, l *Link) {
	read := func(name string) *uint64 {
		b, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			return nil
		}
		n, e := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		if e != nil {
			return nil
		}
		return &n
	}
	if b, e := os.ReadFile(filepath.Join(dir, "duplex")); e == nil {
		if d := strings.TrimSpace(string(b)); d == "full" || d == "half" {
			l.Duplex = d
		}
	}
	l.RXErrors = read("statistics/rx_errors")
	l.TXErrors = read("statistics/tx_errors")
	l.RXDrops = read("statistics/rx_dropped")
	l.TXDrops = read("statistics/tx_dropped")
	l.changes = read("carrier_changes")
}

type carrierWindow struct {
	name        string
	index       int
	changes     uint64
	start, last time.Time
}

// A lower bound since the first consecutive up observation, never host uptime.
func (w *carrierWindow) observe(link *Link, now time.Time) {
	if link != nil {
		link.CarrierSeconds = nil
	}
	if link == nil || link.Carrier == nil || !*link.Carrier || link.changes == nil {
		*w = carrierWindow{}
		return
	}
	if !continuous(w.last, now) || w.name != link.Name || w.index != link.index || w.changes != *link.changes {
		*w = carrierWindow{name: link.Name, index: link.index, changes: *link.changes, start: now}
	}
	w.last = now
	seconds := uint64(now.Sub(w.start) / time.Second)
	link.CarrierSeconds = &seconds
}
