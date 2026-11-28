package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNetworkIdentityValidationAndLegacyHeartbeat(t *testing.T) {
	for _, body := range []string{"", `{}`, `{"network":null}`} {
		report, err := readNetworkIdentity(httptest.NewRecorder(), httptest.NewRequest("POST", "/", strings.NewReader(body)))
		if err != nil || report != nil {
			t.Fatalf("legacy heartbeat changed metadata: %v", err)
		}
	}
	valid := `{"network":{"ip_addresses":["192.168.134.148","2001:db8::1","192.168.134.148"],"mac_addresses":["00-50-56-AA-BB-CC"]}}`
	report, err := readNetworkIdentity(httptest.NewRecorder(), httptest.NewRequest("POST", "/", strings.NewReader(valid)))
	if err != nil || len(report.IPAddresses) != 2 || report.MACAddresses[0] != "00:50:56:aa:bb:cc" {
		t.Fatalf("invalid normalization: %+v %v", report, err)
	}
	for _, body := range []string{`{"endpoint_id":"forged"}`, `{"network":{"ip_addresses":["999.1.1.1"],"mac_addresses":[]}}`, `{"network":{"ip_addresses":[],"mac_addresses":["garbage"]}}`, `{"network":{"ip_addresses":[],"mac_addresses":[]}} {}`, strings.Repeat("x", 17000)} {
		if _, err := readNetworkIdentity(httptest.NewRecorder(), httptest.NewRequest("POST", "/", strings.NewReader(body))); err == nil {
			t.Fatalf("accepted invalid report: %.80s", body)
		}
	}
}
