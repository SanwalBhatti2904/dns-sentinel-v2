package tests

import (
	"os"
	"testing"
	"time"

	"dns-sentinel/internal/dns"
)

// requireInternet skips tests that talk to public resolvers when the machine
// has no working outbound DNS (CI sandboxes, air-gapped hosts). The same code
// paths are exercised offline by the tests in internal/ using a local server.
func requireInternet(t *testing.T) {
	t.Helper()
	if os.Getenv("DNS_SENTINEL_SKIP_LIVE") != "" {
		t.Skip("live-network tests disabled by DNS_SENTINEL_SKIP_LIVE")
	}
	res := dns.Resolve("example.com", "A", "1.1.1.1", 2*time.Second, 0)
	if res.Err != nil || res.Rcode != "NOERROR" || len(res.Answers) == 0 {
		t.Skip("no working outbound DNS to public resolvers; skipping live-network test")
	}
}
