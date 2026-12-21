package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"
)

func TestLabInputs(t *testing.T) {
	for _, q := range []labQuery{
		{"capture", "eth0", "127.0.0.1", "udp", false}, {"capture", "lo", "::1", "tcp", false}, {"capture", "lo", "::1", "udp", true},
		{"iperf", "lo", "::", "udp", false}, {"iperf", "lo", "127.0.0.1", "-u", false}, {"exec", "lo", "::1", "udp", false},
	} {
		if q.valid() {
			t.Fatal(q)
		}
	}
	for _, proto := range []string{"udp", "tcp"} {
		if !(labQuery{"iperf", "lo", "::1", proto, true}).valid() {
			t.Fatal(proto)
		}
	}
	for _, raw := range []string{`{}`, `{"error":"failed","end":{"sum_received":{"bits_per_second":10}}}`, `{"end":{"sum_received":{"bits_per_second":-1}}}`} {
		if _, err := receiverRate(strings.NewReader(raw)); err == nil {
			t.Fatal("failed run presented as speed")
		}
	}
	var out = labOutput{remaining: 4}
	if _, err := io.Copy(&out, strings.NewReader("oversize")); err == nil || out.buffer.Len() != 0 {
		t.Fatal("output cap")
	}
	for i := 0; i <= maxCapture+1; i++ {
		if validCapture(make([]byte, i)) {
			t.Fatal("invalid capture accepted")
		}
	}
}

func TestLabCaptureLifetime(t *testing.T) {
	var s captureSlot
	a, b := [32]byte{1}, [32]byte{2}
	data := []byte("synthetic")
	if s.put(a, data, time.Minute) != nil {
		t.Fatal("write")
	}
	if _, err := s.take(b); err == nil {
		t.Fatal("other session")
	}
	if got, err := s.take(a); err != nil || !bytes.Equal(got, data) {
		t.Fatal("download")
	}
	if _, err := s.take(a); err == nil {
		t.Fatal("reuse")
	}
	if s.put(b, data, 10*time.Millisecond) != nil {
		t.Fatal("write")
	}
	for range 100 {
		time.Sleep(5 * time.Millisecond)
		s.mu.Lock()
		closed := s.file == nil
		s.mu.Unlock()
		if closed {
			return
		}
	}
	t.Fatal("capture not removed")
}
