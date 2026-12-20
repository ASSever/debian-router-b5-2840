package metrics

import (
	"os"
	"testing"
	"time"
)

func TestObservedWAN(t *testing.T) {
	dir := t.TempDir()
	if e := os.Mkdir(dir+"/statistics", 0700); e != nil {
		t.Fatal(e)
	}
	for f, v := range map[string]string{"duplex": "full\n", "statistics/rx_errors": "0", "statistics/tx_dropped": "4", "carrier_changes": "7", "statistics/rx_dropped": "-1"} {
		if e := os.WriteFile(dir+"/"+f, []byte(v), 0600); e != nil {
			t.Fatal(e)
		}
	}
	link := &Link{}
	linkCounters(dir, link)
	if link.Duplex != "full" || link.RXErrors == nil || *link.RXErrors != 0 || link.TXErrors != nil || link.RXDrops != nil || *link.TXDrops != 4 {
		t.Fatal(link)
	}
	up := true
	link.Carrier = &up
	var w carrierWindow
	start := time.Now()
	w.observe(link, start)
	w.observe(link, start.Add(Interval))
	if *link.CarrierSeconds != 30 {
		t.Fatal("elapsed time")
	}
	*link.changes++
	w.observe(link, start.Add(2*Interval))
	if *link.CarrierSeconds != 0 {
		t.Fatal("carrier flap")
	}
	w.observe(link, start.Add(6*Interval))
	if *link.CarrierSeconds != 0 {
		t.Fatal("gap")
	}
	up = false
	w.observe(link, start.Add(7*Interval))
	if link.CarrierSeconds != nil {
		t.Fatal("down")
	}
}
