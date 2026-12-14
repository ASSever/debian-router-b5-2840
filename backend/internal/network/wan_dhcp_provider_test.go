package network

import (
	"bytes"
	"errors"
	"testing"
)

func TestWANProviderRendersAndRejectsForeignProfile(t *testing.T) {
	config := WANProviderConfig{ClientID: "duid-only", Hostname: "router-test", Metric: 6500,
		DNSMode: "manual", DNS: []string{"198.51.100.53"}}
	content := renderProviderBase("enp1s0", config)
	got, owned := importProviderBase(content, "enp1s0")
	if !owned || got == nil || !sameProvider(config, *got) {
		t.Fatal("provider configuration did not round-trip")
	}
	for _, line := range []string{"DNS=198.51.100.53\n", "RouteMetric=6500\n", "UseDNS=no\n",
		"ClientIdentifier=duid-only\n", "SendHostname=yes\n", "Hostname=router-test\n"} {
		if !bytes.Contains(content, []byte(line)) {
			t.Errorf("missing directive %q", line)
		}
	}
	if got, owned := importProviderBase(append(content, []byte("UseDNS=yes\n")...), "enp1s0"); !owned || got != nil {
		t.Fatal("accepted a modified generated configuration")
	}
	if !bytes.Equal(renderProviderBase("enp1s0", WANProviderConfig{}), renderBaseDHCP("enp1s0")) {
		t.Fatal("default client should retain its original file")
	}
}

func TestWANProviderRejectsInvalidInput(t *testing.T) {
	for _, config := range []WANProviderConfig{
		{ClientID: "unknown"}, {Hostname: "x\nUseDNS=no"}, {Hostname: "-test"}, {DNSMode: "manual"},
		{DNSMode: "auto", DNS: []string{"198.51.100.53"}},
		{DNSMode: "manual", DNS: []string{"127.0.0.1"}},
		{DNSMode: "manual", DNS: []string{"198.51.100.53", "198.51.100.53"}},
	} {
		if err := ValidateWANProvider(config); !errors.Is(err, ErrWANProvider) {
			t.Fatalf("invalid settings accepted: %+v", config)
		}
	}
}
