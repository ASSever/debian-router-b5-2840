// Test-only endpoints. One bounded test per listener, no shell or file access.
package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"sort"
	"sync"
	"time"
)

const port = "18144"
const duration = 4 * time.Second
const marker = "B5144"

type profile struct{ Streams, Payload, Mbps int }

var profiles = []profile{{1, 0, 92}, {4, 0, 92}, {1, 512, 50}, {1, 1200, 50}, {2, 0, 24}, {1, 0, 44}}

type sample struct {
	Bytes    uint64
	Seconds  float64
	Packets  uint64
	JitterMS float64
}

func (s *sample) add(x sample) {
	s.Bytes += x.Bytes
	s.Seconds = math.Max(s.Seconds, x.Seconds)
	s.Packets += x.Packets
	s.JitterMS = math.Max(s.JitterMS, x.JitterMS)
}

func address(value string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(value)
	if err != nil || ip.Zone() != "" || ip.Is4In6() || !(ip.IsPrivate() || ip.IsLoopback() || netip.MustParsePrefix("198.18.0.0/15").Contains(ip) || netip.MustParsePrefix("2001:db8::/32").Contains(ip)) {
		return netip.Addr{}, errors.New("lab addresses only")
	}
	return ip, nil
}

// Bound catch-up to two milliseconds even after an extended scheduler stall.
func pace(next *time.Time, bytes, bytesPerSec int) {
	now := time.Now()
	if now.Sub(*next) > 2*time.Millisecond {
		*next = now.Add(-2 * time.Millisecond)
	}
	*next = next.Add(time.Duration(bytes) * time.Second / time.Duration(bytesPerSec))
	if wait := time.Until(*next); wait > 0 {
		time.Sleep(wait)
	}
}

func stream(c net.Conn, send bool, rate int) (sample, error) {
	var s sample
	buf := make([]byte, 16384)
	start := time.Now()
	next := start
	for {
		if send {
			if time.Since(start) >= duration {
				break
			}
			n, err := c.Write(buf)
			if err != nil {
				return s, err
			}
			s.Bytes += uint64(n)
			pace(&next, n, rate)
		} else {
			n, err := c.Read(buf)
			s.Bytes += uint64(n)
			if err == io.EOF {
				break
			}
			if err != nil {
				return s, err
			}
		}
	}
	s.Seconds = time.Since(start).Seconds()
	if s.Bytes == 0 {
		return s, io.ErrUnexpectedEOF
	}
	return s, nil
}

func datagrams(c *net.UDPConn, peer *net.UDPAddr, token [16]byte, send bool, p profile) (sample, error) {
	var s sample
	buf := make([]byte, p.Payload+1)
	copy(buf, token[:])
	start := time.Now()
	next := start
	seen := make([]bool, 60000)
	var previous int64
	if !send {
		c.SetReadDeadline(start.Add(duration + 450*time.Millisecond))
	}
	for {
		if send {
			if time.Since(start) >= duration {
				break
			}
			binary.BigEndian.PutUint64(buf[16:], s.Packets)
			binary.BigEndian.PutUint64(buf[24:], uint64(time.Since(start)))
			if _, err := c.WriteToUDP(buf[:p.Payload], peer); err != nil {
				return s, err
			}
			s.Packets++
			pace(&next, p.Payload, p.Mbps*125000)
		} else {
			n, from, err := c.ReadFromUDP(buf)
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
			if err != nil {
				return s, err
			}
			if from.AddrPort() != peer.AddrPort() || n != p.Payload || string(buf[:16]) != string(token[:]) {
				continue
			}
			seq := binary.BigEndian.Uint64(buf[16:])
			if seq >= uint64(len(seen)) || seen[seq] {
				continue
			}
			seen[seq] = true
			transit := time.Since(start).Nanoseconds() - int64(binary.BigEndian.Uint64(buf[24:]))
			if s.Packets > 0 {
				s.JitterMS += (math.Abs(float64(transit-previous))/1e6 - s.JitterMS) / 16
			}
			previous = transit
			s.Packets++
		}
	}
	if s.Packets == 0 {
		return s, io.ErrUnexpectedEOF
	}
	s.Bytes = s.Packets * uint64(p.Payload)
	s.Seconds = time.Since(start).Seconds()
	return s, nil
}

func expect(r io.Reader, b []byte) error {
	data := make([]byte, len(b))
	if _, err := io.ReadFull(r, data); err != nil {
		return err
	}
	if string(data) != string(b) {
		return errors.New("wrong test header")
	}
	return nil
}

func roundTrips(c net.Conn, server bool, count int) (float64, float64, error) {
	samples := make([]float64, count)
	for i := range samples {
		mark := []byte{byte(i)}
		start := time.Now()
		if server {
			if _, err := c.Write(mark); err != nil {
				return 0, 0, err
			}
			if err := expect(c, mark); err != nil {
				return 0, 0, err
			}
			samples[i] = float64(time.Since(start)) / 1e6
			time.Sleep(40 * time.Millisecond)
		} else {
			if err := expect(c, mark); err != nil {
				return 0, 0, err
			}
			if _, err := c.Write(mark); err != nil {
				return 0, 0, err
			}
		}
	}
	sort.Float64s(samples)
	return samples[(count-1)/2], samples[int(math.Ceil(float64(count)*.95))-1], nil
}

type session struct {
	listener          *net.TCPListener
	destination, peer netip.Addr
	test              int
	reverse           bool
}

func (s session) connect() (net.Conn, error) {
	if s.listener == nil {
		return net.DialTimeout("tcp", net.JoinHostPort(s.destination.String(), port), 1200*time.Millisecond)
	}
	c, err := s.listener.AcceptTCP()
	if err != nil {
		return nil, err
	}
	if c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap() != s.peer {
		c.Close()
		return nil, errors.New("unexpected peer")
	}
	return c, nil
}

func (s session) trial() error {
	server := s.listener != nil
	ctrl, err := s.connect()
	if err != nil {
		return err
	}
	defer ctrl.Close()
	deadline := time.Now().Add(16 * time.Second)
	ctrl.SetDeadline(deadline)
	var header [18]byte
	if server {
		s.listener.SetDeadline(deadline)
		if err := expect(ctrl, []byte(marker)); err != nil {
			return err
		}
		if _, err := rand.Read(header[:16]); err != nil {
			return err
		}
		header[16] = byte(s.test)
		if s.reverse {
			header[17] = 1
		}
		if _, err = ctrl.Write(header[:]); err != nil {
			return err
		}
	} else {
		if _, err = io.WriteString(ctrl, marker); err != nil {
			return err
		}
		if _, err = io.ReadFull(ctrl, header[:]); err != nil {
			return err
		}
		s.test = int(header[16])
		s.reverse = header[17] == 1
	}
	if s.test < 0 || s.test >= len(profiles) || header[17] > 1 {
		return errors.New("invalid profile")
	}
	token := [16]byte(header[:16])
	p := profiles[s.test]
	send := s.reverse == server
	var workers []func() (sample, error)
	if p.Payload == 0 {
		for range p.Streams {
			c, err := s.connect()
			if err != nil {
				return err
			}
			defer c.Close()
			c.SetDeadline(deadline)
			if server {
				if err := expect(c, token[:]); err != nil {
					return err
				}
			} else if _, err = c.Write(token[:]); err != nil {
				return err
			}
			workers = append(workers, func() (sample, error) { defer c.Close(); return stream(c, send, p.Mbps*125000/p.Streams) })
		}
	} else {
		local := ctrl.LocalAddr().(*net.TCPAddr)
		bind := &net.UDPAddr{IP: local.IP}
		if server {
			bind.Port = local.Port
		}
		udp, err := net.ListenUDP("udp", bind)
		if err != nil {
			return err
		}
		defer udp.Close()
		udp.SetDeadline(deadline)
		remote := ctrl.RemoteAddr().(*net.TCPAddr)
		target := &net.UDPAddr{IP: remote.IP, Port: remote.Port}
		if server {
			if _, err := ctrl.Write([]byte{1}); err != nil {
				return err
			}
			buf := make([]byte, 17)
			n, from, err := udp.ReadFromUDP(buf)
			if err != nil || n != 16 || !from.IP.Equal(remote.IP) || string(buf[:n]) != string(token[:]) {
				return errors.New("UDP probe failed")
			}
			target = from
		} else {
			if err := expect(ctrl, []byte{1}); err != nil {
				return err
			}
			if _, err := udp.WriteToUDP(token[:], target); err != nil {
				return err
			}
		}
		workers = append(workers, func() (sample, error) { return datagrams(udp, target, token, send, p) })
	}
	_, idle, err := roundTrips(ctrl, server, 10)
	if err != nil {
		return err
	}
	if server {
		_, err = ctrl.Write([]byte{254})
	} else {
		err = expect(ctrl, []byte{254})
	}
	if err != nil {
		return err
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var combined sample
	var workerErr error
	for _, work := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			x, err := work()
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				workerErr = err
			}
			combined.add(x)
		}()
	}
	p50, p95, err := roundTrips(ctrl, server, 32)
	wg.Wait()
	if err != nil {
		return err
	}
	if workerErr != nil {
		return workerErr
	}
	if !server {
		return binary.Write(ctrl, binary.BigEndian, combined)
	}
	var other sample
	if err := binary.Read(ctrl, binary.BigEndian, &other); err != nil {
		return err
	}
	tx, rx := other, combined
	if send {
		tx, rx = combined, other
	}
	if math.IsNaN(tx.Seconds) || tx.Seconds < duration.Seconds() || tx.Seconds > 12 || rx.Bytes > tx.Bytes || rx.Bytes == 0 || (p.Payload == 0 && rx.Bytes != tx.Bytes) {
		return errors.New("incomplete test")
	}
	elapsed := tx.Seconds
	loss := 0.0
	if p.Payload == 0 {
		elapsed = math.Max(tx.Seconds, rx.Seconds)
	} else {
		if tx.Packets == 0 || rx.Packets > tx.Packets {
			return errors.New("UDP accounting")
		}
		loss = 100 * float64(tx.Packets-rx.Packets) / float64(tx.Packets)
	}
	out := map[string]any{
		"profile": p, "reverse": s.reverse, "ipv6": s.destination.Is6(), "seconds": elapsed,
		"mbps": float64(rx.Bytes) * 8 / elapsed / 1e6, "idle_p95_ms": idle, "p50_ms": p50, "p95_ms": p95,
	}
	if p.Payload != 0 {
		out["pps"] = float64(rx.Packets) / elapsed
		out["loss_pct"] = loss
		out["jitter_ms"] = rx.JitterMS
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}

func main() {
	bind := flag.String("server", "", "local test address")
	peer := flag.String("peer", "", "only allowed source")
	client4 := flag.String("v4", "", "test gateway")
	client6 := flag.String("v6", "", "test host")
	profile := flag.Int("profile", 0, "fixed profile index")
	reverse := flag.Bool("reverse", false, "send from server")
	flag.Parse()
	if *bind != "" {
		local, e1 := address(*bind)
		allowed, e2 := address(*peer)
		if e1 != nil || e2 != nil || local.BitLen() != allowed.BitLen() || *profile < 0 || *profile >= len(profiles) {
			os.Exit(2)
		}
		l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: local.AsSlice(), Port: 18144})
		if err != nil {
			fmt.Println("listener unavailable")
			os.Exit(2)
		}
		defer l.Close()
		l.SetDeadline(time.Now().Add(16 * time.Second))
		if err := (session{l, local, allowed, *profile, *reverse}).trial(); err != nil {
			fmt.Printf("trial failed: %v\n", err)
			os.Exit(1)
		}
		return
	}
	v4, e1 := address(*client4)
	v6, e2 := address(*client6)
	if e1 != nil || e2 != nil || !v4.Is4() || !v6.Is6() {
		os.Exit(2)
	}
	fmt.Println("B5 144: bounded LAN tests. Ctrl+C to stop.")
	end := time.Now().Add(45 * time.Minute)
	last := time.Now()
	for i := 0; i < 2400 && time.Now().Before(end) && time.Since(last) < 4*time.Minute; i++ {
		dst := []netip.Addr{v4, v6}[i%2]
		if (session{destination: dst}).trial() == nil {
			fmt.Println("trial complete")
			last = time.Now()
		}
		time.Sleep(300 * time.Millisecond)
	}
}
