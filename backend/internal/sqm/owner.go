package sqm

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func (s state) owns(dev string) bool {
	var links []struct {
		Alias string `json:"ifalias"`
		Info  struct {
			Kind string `json:"info_kind"`
		} `json:"linkinfo"`
	}
	return query(&links, ip, "-d", "link", "show", "dev", dev) && len(links) == 1 && links[0].Alias == s.Token && links[0].Info.Kind == "ifb"
}

func (s state) redirect(i int) bool {
	d := sides[i]
	var filters []struct {
		Pref           int
		Kind, Protocol string
		Options        struct {
			Handle  int
			Actions []struct {
				Kind, Direction string
				Action          string `json:"mirred_action"`
				To              string `json:"to_dev"`
			}
		}
	}
	if !query(&filters, tc, "filter", "show", "dev", s.Device, d.hook) {
		return false
	}
	for _, f := range filters {
		if f.Pref == 41140 && f.Kind == "matchall" && f.Protocol == "all" && f.Options.Handle == 1 && len(f.Options.Actions) == 1 {
			a := f.Options.Actions[0]
			return a.Kind == "mirred" && a.Action == "redirect" && a.Direction == "egress" && a.To == d.ifb
		}
	}
	return false
}

func (s state) ready() bool {
	if !s.Attached {
		return false
	}
	for i, d := range sides {
		if !s.owns(d.ifb) || !s.redirect(i) {
			return false
		}
		rate := int64([]int{s.Profile.Up, s.Profile.Down}[i]) * 125
		var q []queue
		if !query(&q, tc, "qdisc", "show", "dev", d.ifb) {
			return false
		}
		if s.Profile.Mode == "cake" {
			if len(q) != 1 || q[0].Kind != "cake" || q[0].Handle != "b500:" || q[0].Options.Bandwidth != rate || q[0].Options.Overhead != s.Profile.Overhead {
				return false
			}
		} else {
			var classes []struct {
				Class    string
				Handle   string
				Rate     int64
				Overhead int
			}
			if len(q) != 2 || q[0].Kind != "htb" || q[1].Kind != "fq_codel" || !query(&classes, tc, "class", "show", "dev", d.ifb) {
				return false
			}
			// fq_codel exports dynamic per-flow classes while traffic is running.
			found := false
			for _, c := range classes {
				if c.Class == "fq_codel" {
					continue
				}
				if found || c.Class != "htb" || c.Handle != "b500:10" || c.Rate != rate || c.Overhead != s.Profile.Overhead {
					return false
				}
				found = true
			}
			if !found {
				return false
			}
		}
	}
	return true
}

// Cleanup also runs as ExecStopPost if the worker dies. Never delete
// the WAN root or another application's filters.
func Cleanup() error {
	s, err := load()
	if err != nil || s == nil {
		return err
	}
	return s.cleanup()
}

func (s state) cleanup() error {
	link, _ := net.InterfaceByName(s.Device)
	if s.Attached && link != nil && link.Index == s.Index {
		empty := true
		for i, d := range sides {
			if s.owns(d.ifb) && s.redirect(i) {
				if err := run(tc, "filter", "del", "dev", s.Device, d.hook, "protocol", "all", "pref", "41140", "handle", "1", "matchall"); err != nil {
					return err
				}
			}
			var remaining []json.RawMessage
			if !query(&remaining, tc, "filter", "show", "dev", s.Device, d.hook) || len(remaining) > 0 {
				empty = false
			}
		}
		if empty {
			var qs []queue
			if !query(&qs, tc, "qdisc", "show", "dev", s.Device) {
				return errors.New("SQM lookup failed")
			}
			for _, q := range qs {
				if q.Kind == "clsact" && q.Handle == "ffff:" {
					if err := run(tc, "qdisc", "del", "dev", s.Device, "clsact"); err != nil {
						return err
					}
				}
			}
		}
	}
	for _, d := range sides {
		if s.owns(d.ifb) {
			if err := run(ip, "link", "del", "dev", d.ifb); err != nil {
				return err
			}
		}
	}
	return os.Remove(stateFile)
}

func Encoded(p Profile) string {
	b, _ := json.Marshal(p)
	return base64.RawURLEncoding.EncodeToString(b)
}

func Worker(dev, encoded string) error {
	var p Profile
	b, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || json.Unmarshal(b, &p) != nil || Encoded(p) != encoded || !p.Valid() {
		return errors.New("invalid SQM profile")
	}
	if _, err := os.Stat(stateFile); !os.IsNotExist(err) {
		return errors.New("SQM state already present")
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, os.Interrupt)
	defer signal.Stop(sig)
	s, err := start(dev, p)
	if err != nil {
		return err
	}
	defer Cleanup()
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: os.Getenv("NOTIFY_SOCKET"), Net: "unixgram"})
	if err != nil {
		return err
	}
	_, err = conn.Write([]byte("READY=1"))
	conn.Close()
	if err != nil {
		return err
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-sig:
			return nil
		case <-ticker.C:
			link, err := net.InterfaceByName(dev)
			if err != nil || link.Index != s.Index || !s.ready() {
				return errors.New("SQM ownership lost")
			}
		}
	}
}
