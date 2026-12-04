package main

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRouterHTTPServerRejectsOversizedRequest(t *testing.T) {
	server := newHTTPServer("", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("oversized request reached the handler")
	}))
	request := httptest.NewRequest(http.MethodPost, restoreRoute, nil)
	request.ContentLength = maxRestoreBytes + 1
	response := httptest.NewRecorder()
	server.Handler.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized request returned %d", response.Code)
	}
}

func TestRouterHTTPServerTerminatesSlowBody(t *testing.T) {
	server := newHTTPServer("", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			http.Error(w, "incomplete request", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	if server.ReadTimeout != httpReadTimeout || server.ReadHeaderTimeout != httpHeaderTimeout ||
		server.WriteTimeout != httpWriteTimeout || server.IdleTimeout != httpIdleTimeout ||
		server.MaxHeaderBytes != httpHeaderLimit {
		t.Fatal("router HTTP defaults are missing")
	}
	server.ReadTimeout = 150 * time.Millisecond
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	defer func() {
		_ = server.Close()
		if err := <-served; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("unexpected server exit: %v", err)
		}
	}()

	connection, err := net.DialTimeout("tcp", listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	request := "POST /api/auth/login HTTP/1.1\r\nHost: router.test\r\nContent-Length: 8\r\n\r\n{"
	if _, err := io.WriteString(connection, request); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(connection), nil)
	if err != nil {
		t.Fatalf("incomplete body did not receive a bounded response: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "incomplete request") {
		t.Fatalf("slow body status=%d, error=%v", response.StatusCode, err)
	}
}
