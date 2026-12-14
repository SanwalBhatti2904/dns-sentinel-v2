package testutil

import (
	"os"
	"strconv"
	"testing"
	"time"
)

// TestHoldFixture keeps a fixture resolver running so the real binary and the
// browser-side tests can query it. It only runs when DNS_SENTINEL_FIXTURE_HOLD
// is set to a number of seconds; the address is written to the file named by
// DNS_SENTINEL_FIXTURE_ADDR_FILE.
func TestHoldFixture(t *testing.T) {
	secs, err := strconv.Atoi(os.Getenv("DNS_SENTINEL_FIXTURE_HOLD"))
	if err != nil {
		t.Skip("set DNS_SENTINEL_FIXTURE_HOLD=<seconds> to run")
	}
	f := StartDNS(t,
		`demo.test. 300 IN A 192.0.2.10`,
		`demo.test. 300 IN AAAA 2001:db8::10`,
		`demo.test. 300 IN MX 10 mail.demo.test.`,
		`demo.test. 300 IN NS ns1.demo.test.`,
		`demo.test. 300 IN TXT "v=spf1 ip4:192.0.2.0/24 ~all"`,
		`demo.test. 300 IN TXT "<img src=x onerror=alert(1)>"`,
		`demo.test. 300 IN SOA ns1.demo.test. hostmaster.demo.test. 1 7200 3600 1209600 300`,
		`_dmarc.demo.test. 300 IN TXT "v=DMARC1; p=none; rua=mailto:r@demo.test"`,
	)
	os.WriteFile(os.Getenv("DNS_SENTINEL_FIXTURE_ADDR_FILE"), []byte(f.Addr), 0600)
	time.Sleep(time.Duration(secs) * time.Second)
}
