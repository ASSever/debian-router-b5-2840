package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRoleChangeRequiresManagementListener(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "https://127.0.0.1:8081/api/network/roles/confirm", nil)
	if roleManagementIngress(request) {
		t.Fatal("Host header alone must not qualify as a management connection")
	}
	for _, entry := range []struct {
		local string
		want  bool
	}{
		{local: "127.0.0.1:8081", want: true},
		{local: "127.0.0.1:8443"},
		{local: "192.0.2.1:8081"},
		{local: "0.0.0.0:8081"},
	} {
		t.Run(entry.local, func(t *testing.T) {
			local, err := net.ResolveTCPAddr("tcp", entry.local)
			if err != nil {
				t.Fatal(err)
			}
			r := request.WithContext(context.WithValue(request.Context(), http.LocalAddrContextKey, local))
			if got := roleManagementIngress(r); got != entry.want {
				t.Fatalf("management ingress = %v, want %v", got, entry.want)
			}
		})
	}
}
