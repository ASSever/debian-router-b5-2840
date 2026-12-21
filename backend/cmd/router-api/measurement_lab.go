package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"time"
)

// This entry point runs only in the optional PrivateNetwork unit. It shares
// neither the API's data directory nor any live links with the appliance.
const labSocket = "/run/debian-router-lab/control.sock"
const maxCapture = 24 + 8*(16+96)

var errMeasurement = errors.New("measurement unavailable")

type labQuery struct {
	Operation string `json:"operation"`
	Interface string `json:"interface"`
	Address   string `json:"address"`
	Protocol  string `json:"protocol"`
	Reverse   bool   `json:"reverse"`
}

func (q labQuery) valid() bool {
	if q.Interface != "lo" || (q.Address != "127.0.0.1" && q.Address != "::1") {
		return false
	}
	switch q.Operation {
	case "capture":
		return q.Protocol == "udp" && !q.Reverse
	case "iperf":
		return q.Protocol == "tcp" || q.Protocol == "udp"
	}
	return false
}

type labResult struct {
	BPS  float64 `json:"bps,omitempty"`
	Size int     `json:"size,omitempty"`
	Data []byte  `json:"data,omitempty"`
}

func isolatedLoopback() bool {
	links, err := net.Interfaces()
	return err == nil && len(links) == 1 && links[0].Name == "lo" && links[0].Flags&net.FlagLoopback != 0 && links[0].Flags&net.FlagUp != 0
}

func serveLab() error {
	if !isolatedLoopback() || os.Getenv("RUNTIME_DIRECTORY") != "/run/debian-router-lab" {
		return errMeasurement
	}
	listener, err := net.Listen("unix", labSocket)
	if err != nil {
		return err
	}
	defer listener.Close()
	if err = os.Chmod(labSocket, 0660); err != nil {
		return err
	}
	s := http.Server{Handler: http.HandlerFunc(runLab), ReadTimeout: 2 * time.Second, WriteTimeout: 9 * time.Second, IdleTimeout: 2 * time.Second, MaxHeaderBytes: 2048}
	return s.Serve(listener)
}

var workerGate probeGate

func runLab(w http.ResponseWriter, r *http.Request) {
	var q labQuery
	if r.Method != "POST" || r.URL.RequestURI() != "/" || decodeLimitedJSON(w, r, &q, 512) != nil || !q.valid() {
		w.WriteHeader(400)
		return
	}
	// Read the complete body before starting. Closing the control connection
	// cancels the command context, including a one-off server.
	if !isolatedLoopback() {
		w.WriteHeader(503)
		return
	}
	if status := workerGate.enter(time.Now()); status != 0 {
		w.WriteHeader(status)
		return
	}
	defer workerGate.leave()
	ctx, cancel := context.WithTimeout(r.Context(), 7*time.Second)
	defer cancel()
	var out labResult
	var err error
	if q.Operation == "capture" {
		out.Data, err = captureSynthetic(ctx, q.Address)
	} else {
		out.BPS, err = throughput(ctx, q)
	}
	if err != nil || ctx.Err() != nil {
		w.WriteHeader(503)
		return
	}
	writeJSON(w, 200, out)
}

type labOutput struct {
	buffer    bytes.Buffer
	remaining int
}

func (w *labOutput) Write(b []byte) (int, error) {
	if len(b) > w.remaining {
		return 0, errMeasurement
	}
	w.remaining -= len(b)
	return w.buffer.Write(b)
}

var labMarker = []byte("router-lab")

func validCapture(b []byte) bool {
	if len(b) > maxCapture || len(b) < 24 || binary.LittleEndian.Uint32(b) != 0xa1b2c3d4 || binary.LittleEndian.Uint32(b[20:]) != 1 {
		return false
	}
	b = b[24:]
	for range 8 {
		if len(b) < 16 {
			return false
		}
		n := binary.LittleEndian.Uint32(b[8:])
		if n > 96 || n != binary.LittleEndian.Uint32(b[12:]) || len(b) < 16+int(n) || !bytes.HasSuffix(b[16:16+n], labMarker) {
			return false
		}
		b = b[16+n:]
	}
	return len(b) == 0
}

func captureSynthetic(ctx context.Context, address string) ([]byte, error) {
	family := "ip"
	if address == "::1" {
		family = "ip6"
	}
	dest := &net.UDPAddr{IP: net.ParseIP(address), Port: 51299}
	sink, err := net.ListenUDP("udp", dest)
	if err != nil {
		return nil, err
	}
	defer sink.Close()
	sender, err := net.DialUDP("udp", nil, dest)
	if err != nil {
		return nil, err
	}
	defer sender.Close()
	c := exec.CommandContext(ctx, "/usr/bin/tcpdump", "-i", "lo", "-p", "-n", "-c", "8", "-s", "96", "-w", "-", family, "and", "udp", "and", "src", "host", address, "and", "dst", "host", address, "and", "dst", "port", "51299")
	out := labOutput{remaining: maxCapture}
	c.Stdout = &out
	if err = c.Start(); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			_, _ = sender.Write(labMarker)
		case err := <-done:
			if err != nil || !validCapture(out.buffer.Bytes()) {
				return nil, errMeasurement
			}
			return out.buffer.Bytes(), nil
		}
	}
}

func throughput(ctx context.Context, q labQuery) (float64, error) {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	family := "-4"
	if q.Address == "::1" {
		family = "-6"
	}
	const program = "/usr/bin/iperf3"
	server := exec.CommandContext(ctx, program, family, "-s", "-1", "-B", q.Address, "-p", "5201", "--idle-timeout", "5", "--server-bitrate-limit", "4M")
	if err := server.Start(); err != nil {
		return 0, err
	}
	done := make(chan error, 1)
	go func() { done <- server.Wait() }()
	select {
	case <-done:
		return 0, errMeasurement
	case <-time.After(250 * time.Millisecond):
	}
	args := []string{family, "-c", q.Address, "-B", q.Address, "-p", "5201", "--connect-timeout", "1000", "-J", "-t", "2", "-b", "2M", "-l", "1200"}
	if q.Protocol == "udp" {
		args = append(args, "-u")
	}
	if q.Reverse {
		args = append(args, "-R")
	}
	client := exec.CommandContext(ctx, program, args...)
	buf := labOutput{remaining: 64 << 10}
	client.Stdout = &buf
	err := client.Run()
	if err != nil {
		stop()
	}
	if serverErr := <-done; err != nil || serverErr != nil {
		return 0, errMeasurement
	}
	return receiverRate(&buf.buffer)
}

func receiverRate(input io.Reader) (float64, error) {
	var result struct {
		Error string `json:"error"`
		End   struct {
			Received struct {
				Rate float64 `json:"bits_per_second"`
			} `json:"sum_received"`
		} `json:"end"`
	}
	if json.NewDecoder(input).Decode(&result) != nil || result.Error != "" || result.End.Received.Rate <= 0 {
		return 0, errMeasurement
	}
	return result.End.Received.Rate, nil
}
