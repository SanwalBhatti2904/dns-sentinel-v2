package tests

import (
	"strings"
	"testing"
	"time"

	"dns-sentinel/internal/dns"
)

func TestResolveARecord(t *testing.T) {
	requireInternet(t)
	res := dns.Resolve("example.com", "A", "1.1.1.1", 3*time.Second, 1)

	if res.Err != nil {
		t.Fatalf("Expected no error, got: %v", res.Err)
	}
	if res.Rcode != "NOERROR" {
		t.Errorf("Expected NOERROR, got: %s", res.Rcode)
	}
	if len(res.Records) == 0 {
		t.Error("Expected at least one A record")
	}
	if res.Latency == 0 {
		t.Error("Expected latency to be greater than 0")
	}
}

func TestResolveMXRecord(t *testing.T) {
	requireInternet(t)
	res := dns.Resolve("gmail.com", "MX", "8.8.8.8", 3*time.Second, 1)

	if res.Err != nil {
		t.Fatalf("Expected no error, got: %v", res.Err)
	}
	if !strings.Contains(strings.Join(res.Records, " "), "MX") {
		t.Error("Expected MX record in response")
	}
}

func TestInvalidRecordType(t *testing.T) {
	res := dns.Resolve("example.com", "INVALID", "1.1.1.1", 3*time.Second, 1)

	if res.Err == nil {
		t.Fatal("Expected error for invalid record type")
	}
	if !strings.Contains(res.Err.Error(), "unsupported record type") {
		t.Errorf("Expected unsupported record type error, got: %v", res.Err)
	}
}
