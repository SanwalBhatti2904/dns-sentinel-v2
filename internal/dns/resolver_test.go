package dns

import (
	"strings"
	"testing"
	"time"

	"dns-sentinel/internal/testutil"
)

func TestResolveStructuredAnswers(t *testing.T) {
	f := testutil.StartDNS(t,
		`example.test. 300 IN A 192.0.2.10`,
		`example.test. 300 IN TXT "v=spf1 " "include:_spf.example.test ~all"`,
	)
	res := Resolve("example.test", "A", f.Addr, time.Second, 0)
	if res.Err != nil || res.Rcode != "NOERROR" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if len(res.Answers) != 1 || res.Answers[0].Value != "192.0.2.10" || res.Answers[0].TTL != 300 || res.Answers[0].Type != "A" {
		t.Fatalf("bad answer: %+v", res.Answers)
	}
	if len(res.Records) != 1 || !strings.Contains(res.Records[0], "192.0.2.10") {
		t.Fatalf("legacy Records not populated: %v", res.Records)
	}
	txt := Resolve("example.test", "TXT", f.Addr, time.Second, 0)
	if len(txt.Answers) != 1 || txt.Answers[0].Value != "v=spf1 include:_spf.example.test ~all" {
		t.Fatalf("TXT character-strings were not joined: %+v", txt.Answers)
	}
}

func TestResolveNXDOMAINAndNoData(t *testing.T) {
	f := testutil.StartDNS(t, `example.test. 300 IN A 192.0.2.10`)
	if r := Resolve("nope.test", "A", f.Addr, time.Second, 0); r.Rcode != "NXDOMAIN" || len(r.Answers) != 0 {
		t.Fatalf("expected NXDOMAIN, got %+v", r)
	}
	if r := Resolve("example.test", "MX", f.Addr, time.Second, 0); r.Rcode != "NOERROR" || len(r.Answers) != 0 {
		t.Fatalf("expected NOERROR/no data, got %+v", r)
	}
}

func TestResolveRetriesOverTCPWhenTruncated(t *testing.T) {
	f := testutil.StartDNS(t, `example.test. 300 IN A 192.0.2.10`)
	f.TruncateUDP(true)
	res := Resolve("example.test", "A", f.Addr, time.Second, 0)
	if res.Err != nil || !res.UsedTCP || len(res.Answers) != 1 {
		t.Fatalf("TCP fallback failed: %+v", res)
	}
}

func TestResolveFailureIsReported(t *testing.T) {
	res := Resolve("example.test", "A", "127.0.0.1:1", 200*time.Millisecond, 0)
	if res.Err == nil {
		t.Fatal("expected an error for an unreachable resolver")
	}
}

func TestUnsupportedType(t *testing.T) {
	if r := Resolve("example.test", "BOGUS", "127.0.0.1:1", time.Second, 0); r.Err == nil {
		t.Fatal("expected unsupported type error")
	}
}

func TestValidateDomain(t *testing.T) {
	good := map[string]string{"Example.COM.": "example.com", " _dmarc.example.com ": "_dmarc.example.com", "a-b.example.org": "a-b.example.org"}
	for in, want := range good {
		got, err := ValidateDomain(in)
		if err != nil || got != want {
			t.Errorf("ValidateDomain(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{"", "a..b", "-a.com", "a-.com", "exa mple.com", "ex;ample.com", "münchen.de", strings.Repeat("a", 64) + ".com", strings.Repeat("a.", 130) + "com", "a/b.com"}
	for _, in := range bad {
		if _, err := ValidateDomain(in); err == nil {
			t.Errorf("ValidateDomain(%q) should fail", in)
		}
	}
}

func TestValidateResolverAndNormalizeServer(t *testing.T) {
	cases := map[string]string{
		"1.1.1.1":                   "1.1.1.1:53",
		"1.1.1.1:5353":              "1.1.1.1:5353",
		"2606:4700:4700::1111":      "[2606:4700:4700::1111]:53",
		"[2606:4700:4700::1111]:53": "[2606:4700:4700::1111]:53",
		"dns.example.com":           "dns.example.com:53",
	}
	for in, want := range cases {
		got, err := ValidateResolver(in)
		if err != nil || got != want {
			t.Errorf("ValidateResolver(%q) = %q, %v; want %q", in, got, err, want)
		}
		if n := NormalizeServer(in); n != want {
			t.Errorf("NormalizeServer(%q) = %q; want %q", in, n, want)
		}
	}
	for _, in := range []string{"", "1.1.1.1:0", "1.1.1.1:70000", "bad host", "1.1.1.1:abc", "http://x"} {
		if _, err := ValidateResolver(in); err == nil {
			t.Errorf("ValidateResolver(%q) should fail", in)
		}
	}
}

func TestNormalizeQueryNamePTR(t *testing.T) {
	got, err := NormalizeQueryName("192.0.2.5", "PTR")
	if err != nil || got != "5.2.0.192.in-addr.arpa" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestComparePropagationConcurrentAndDivergent(t *testing.T) {
	a := testutil.StartDNS(t, `example.test. 300 IN A 192.0.2.1`)
	b := testutil.StartDNS(t, `example.test. 60 IN A 192.0.2.1`) // same answer, different TTL
	c := testutil.StartDNS(t, `example.test. 300 IN A 192.0.2.99`)
	for _, f := range []*testutil.DNSFixture{a, b, c} {
		f.SetDelay(300 * time.Millisecond)
	}
	rep := Compare("example.test", "A", []string{a.Addr, b.Addr, c.Addr}, 2*time.Second, 0, 8)
	if rep.Answered != 3 || rep.Failed != 0 {
		t.Fatalf("unexpected outcome counts: %+v", rep)
	}
	if rep.Consistent || len(rep.Groups) != 2 {
		t.Fatalf("expected 2 answer groups, got %d (consistent=%v)", len(rep.Groups), rep.Consistent)
	}
	if rep.Outcomes[0].Group != rep.Outcomes[1].Group || rep.Outcomes[0].Group == rep.Outcomes[2].Group {
		t.Fatalf("TTL must be ignored when grouping: %+v", rep.Outcomes)
	}
	// Three 300 ms resolvers queried one after another would take >= 900 ms.
	if rep.WallMs >= 800 || rep.SumLatencyMs < 850 {
		t.Fatalf("queries did not run concurrently: wall=%dms sum=%dms", rep.WallMs, rep.SumLatencyMs)
	}
}

func TestCompareConsistentAndFailure(t *testing.T) {
	a := testutil.StartDNS(t, `example.test. 300 IN A 192.0.2.1`)
	b := testutil.StartDNS(t, `example.test. 300 IN A 192.0.2.1`)
	rep := Compare("example.test", "A", []string{a.Addr, b.Addr}, time.Second, 0, 4)
	if !rep.Consistent || len(rep.Groups) != 1 {
		t.Fatalf("expected consistent: %+v", rep)
	}
	rep = Compare("example.test", "A", []string{a.Addr, "127.0.0.1:1"}, 300*time.Millisecond, 0, 4)
	if rep.Failed != 1 || rep.Answered != 1 || rep.Consistent {
		t.Fatalf("failure not reflected: %+v", rep)
	}
}

func TestIsDNSSECMetadata(t *testing.T) {
	for _, c := range []struct {
		rr, q string
		want  bool
	}{
		{"RRSIG", "A", true}, {"rrsig", "A", true}, {"NSEC", "A", true}, {"NSEC3", "TXT", true},
		{"A", "A", false}, {"CNAME", "A", false}, {"RRSIG", "RRSIG", false}, {"NSEC", "NSEC", false}, {"DNSKEY", "DNSKEY", false},
	} {
		if got := IsDNSSECMetadata(c.rr, c.q); got != c.want {
			t.Errorf("IsDNSSECMetadata(%s,%s) = %v", c.rr, c.q, got)
		}
	}
}

func TestPropagationIgnoresPerQuerySignatures(t *testing.T) {
	sig := func(b64 string) string {
		return `s.test. 300 IN RRSIG A 13 2 300 20261214000000 20261201000000 12345 s.test. ` + b64
	}
	a := testutil.StartDNS(t, `s.test. 300 IN A 192.0.2.1`, sig("mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ=="))
	b := testutil.StartDNS(t, `s.test. 300 IN A 192.0.2.1`, sig("AAsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ=="))
	if r := Resolve("s.test", "A", a.Addr, time.Second, 0); len(r.Answers) != 2 {
		t.Fatalf("fixture should return the A record and its RRSIG, got %+v", r.Answers)
	}
	rep := Compare("s.test", "A", []string{a.Addr, b.Addr}, time.Second, 0, 4)
	if !rep.Consistent || len(rep.Groups) != 1 {
		t.Fatalf("different signatures were reported as disagreement: %+v", rep.Groups)
	}
}
