package security

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"dns-sentinel/internal/testutil"
)

func find(r *SecurityReport, cat string, sev Severity) *Finding {
	for i := range r.Findings {
		if r.Findings[i].Category == cat && r.Findings[i].Severity == sev {
			return &r.Findings[i]
		}
	}
	return nil
}

func analyze(f *testutil.DNSFixture, domain, selector string) *SecurityReport {
	return AnalyzeSecurity(domain, selector, f.Addr, time.Second, 0)
}

func dkimKey(t *testing.T, bits int) string {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return base64.StdEncoding.EncodeToString(der)
}

func TestWellConfiguredDomain(t *testing.T) {
	key := dkimKey(t, 2048)
	f := testutil.StartDNS(t,
		`good.test. 300 IN A 192.0.2.1`,
		`good.test. 300 IN TXT "v=spf1 ip4:192.0.2.0/24 -all"`,
		`_dmarc.good.test. 300 IN TXT "v=DMARC1; p=reject; rua=mailto:r@good.test"`,
		`sel._domainkey.good.test. 300 IN TXT "v=DKIM1; k=rsa; p=`+key+`"`,
		`good.test. 300 IN CAA 0 issue "letsencrypt.org"`,
		`good.test. 300 IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==`,
		`good.test. 300 IN DS 12345 13 2 49FD46E6C4B45C55D4AC49FD46E6C4B45C55D4AC49FD46E6C4B45C55D4AC49FD`,
	)
	r := analyze(f, "good.test", "sel")
	for _, fd := range r.Findings {
		if fd.Severity == SeverityConfirmedIssue || fd.Severity == SeverityPotentialConcern {
			t.Errorf("unexpected finding on a healthy domain: %+v", fd)
		}
	}
	if r.Score == nil || r.Score.Value != 100 || r.Score.Grade != "A" || r.Score.Coverage != 100 || r.Score.Partial {
		t.Fatalf("score = %+v", r.Score)
	}
	if fd := find(r, "DKIM", SeverityInformational); fd == nil || !strings.Contains(fd.Description, "2048-bit") {
		t.Errorf("expected key size evidence, got %+v", fd)
	}
}

func TestMissingEverything(t *testing.T) {
	f := testutil.StartDNS(t, `bare.test. 300 IN A 192.0.2.1`)
	r := analyze(f, "bare.test", "")
	for _, cat := range []string{"SPF", "DMARC"} {
		if find(r, cat, SeverityConfirmedIssue) == nil {
			t.Errorf("%s: expected CRITICAL", cat)
		}
	}
	if find(r, "CAA", SeverityPotentialConcern) == nil || find(r, "DNSSEC", SeverityPotentialConcern) == nil {
		t.Error("expected CAA and DNSSEC warnings")
	}
	if find(r, "DKIM", SeverityUnableToVerify) == nil {
		t.Error("DKIM without selector must be UNKNOWN")
	}
	// 2 critical (-40) + 2 warning (-14) = 46; DKIM unknown -> 4 of 5 categories evaluated.
	if r.Score == nil || r.Score.Value != 46 || r.Score.Grade != "F" || r.Score.Coverage != 80 || !r.Score.Partial {
		t.Fatalf("score = %+v", r.Score)
	}
	if r.Score.Risk != 5.4 {
		t.Errorf("risk = %v, want 5.4", r.Score.Risk)
	}
}

func TestNXDOMAINStopsAnalysis(t *testing.T) {
	f := testutil.StartDNS(t, `other.test. 300 IN A 192.0.2.1`)
	r := analyze(f, "missing.test", "sel")
	if len(r.Findings) != 1 || r.Findings[0].Category != "DOMAIN" || r.Findings[0].Severity != SeverityUnableToVerify {
		t.Fatalf("findings = %+v", r.Findings)
	}
	if r.Score != nil {
		t.Error("no score may be reported for a non-existent domain")
	}
}

func TestLookupFailureIsUnknownNotMissing(t *testing.T) {
	// Nothing listens on this port: a network failure must never read as "no SPF record".
	r := AnalyzeSecurity("example.test", "sel", "127.0.0.1:1", 150*time.Millisecond, 0)
	for _, fd := range r.Findings {
		if fd.Severity != SeverityUnableToVerify {
			t.Errorf("failed lookup produced a definitive finding: %+v", fd)
		}
	}
	if r.Score != nil {
		t.Errorf("score must be withheld, got %+v", r.Score)
	}
}

func TestSPFRules(t *testing.T) {
	cases := []struct {
		name, txt string
		cat       string
		sev       Severity
	}{
		{"plus-all", `v=spf1 +all`, "SPF", SeverityConfirmedIssue},
		{"bare-all", `v=spf1 all`, "SPF", SeverityConfirmedIssue},
		{"neutral", `v=spf1 ip4:192.0.2.1 ?all`, "SPF", SeverityPotentialConcern},
		{"no-all", `v=spf1 ip4:192.0.2.1`, "SPF", SeverityPotentialConcern},
		{"softfail-info", `v=spf1 ip4:192.0.2.1 ~all`, "SPF", SeverityInformational},
		{"ptr", `v=spf1 ptr -all`, "SPF", SeverityInformational},
		{"too-many-lookups", `v=spf1 include:a.test include:b.test include:c.test include:d.test include:e.test include:f.test include:g.test include:h.test include:i.test include:j.test mx -all`, "SPF", SeverityPotentialConcern},
	}
	for _, c := range cases {
		f := testutil.StartDNS(t, `x.test. 300 IN TXT "`+c.txt+`"`)
		r := analyze(f, "x.test", "")
		if find(r, c.cat, c.sev) == nil {
			t.Errorf("%s: expected %s %s, got %+v", c.name, c.cat, c.sev, r.Findings)
		}
	}
	f := testutil.StartDNS(t, `x.test. 300 IN TXT "v=spf1 -all"`, `x.test. 300 IN TXT "v=spf1 +all"`)
	if r := analyze(f, "x.test", ""); find(r, "SPF", SeverityConfirmedIssue) == nil {
		t.Error("multiple SPF records must be CRITICAL")
	}
}

func TestDMARCTagParsing(t *testing.T) {
	// "sp=none" contains the text "p=none"; it must not be mistaken for p=none.
	f := testutil.StartDNS(t,
		`x.test. 300 IN A 192.0.2.1`,
		`_dmarc.x.test. 300 IN TXT "v=DMARC1; p=reject; sp=none; pct=50; rua=mailto:a@x.test"`,
	)
	r := analyze(f, "x.test", "")
	for _, fd := range r.Findings {
		if fd.Category == "DMARC" && strings.Contains(fd.Description, "'none' (monitoring") {
			t.Fatalf("sp=none misread as p=none: %+v", fd)
		}
	}
	if find(r, "DMARC", SeverityInformational) == nil {
		t.Error("expected policy INFO for p=reject")
	}
	var sub, pct bool
	for _, fd := range r.Findings {
		if fd.Category == "DMARC" && fd.Severity == SeverityPotentialConcern {
			sub = sub || strings.Contains(fd.Description, "sp=none")
			pct = pct || strings.Contains(fd.Description, "pct=50")
		}
	}
	if !sub || !pct {
		t.Errorf("expected sp=none and pct warnings: %+v", r.Findings)
	}

	f = testutil.StartDNS(t, `x.test. 300 IN A 192.0.2.1`, `_dmarc.x.test. 300 IN TXT "v=DMARC1; p=none"`)
	if r := analyze(f, "x.test", ""); find(r, "DMARC", SeverityPotentialConcern) == nil {
		t.Error("p=none must warn")
	}
}

func TestDKIMKeyStrengthAndRevocation(t *testing.T) {
	weak := dkimKey(t, 512)
	f := testutil.StartDNS(t,
		`x.test. 300 IN A 192.0.2.1`,
		`weak._domainkey.x.test. 300 IN TXT "v=DKIM1; k=rsa; p=`+weak+`"`,
		`gone._domainkey.x.test. 300 IN TXT "v=DKIM1; k=rsa; p="`,
		`test._domainkey.x.test. 300 IN TXT "v=DKIM1; k=rsa; t=y; p=`+dkimKey(t, 2048)+`"`,
	)
	if r := analyze(f, "x.test", "weak"); find(r, "DKIM", SeverityPotentialConcern) == nil {
		t.Errorf("512-bit key must warn: %+v", r.Findings)
	}
	if r := analyze(f, "x.test", "gone"); find(r, "DKIM", SeverityPotentialConcern) == nil {
		t.Error("revoked key must warn")
	}
	if r := analyze(f, "x.test", "test"); find(r, "DKIM", SeverityPotentialConcern) == nil {
		t.Error("t=y must warn")
	}
	if r := analyze(f, "x.test", "absent"); find(r, "DKIM", SeverityConfirmedIssue) == nil {
		t.Error("missing selector record must be CRITICAL")
	}
}

func TestDNSSECWeakAlgorithm(t *testing.T) {
	f := testutil.StartDNS(t,
		`x.test. 300 IN A 192.0.2.1`,
		`x.test. 300 IN DNSKEY 257 3 5 AwEAAaetidLzsKWUt4swWR8yu0wPHPiUi8LUsAD0QPWU+wzt89epO6tHzkvKAIWfWtbT0MXE3fPmjQpGhOZkr7YpX3aqJPmX8TgDH5YMFvA7WqXMl9MOkV9cQnAO1LzAHtL5+gh9a8GQQ+K+bvjkpOsTbjvCuxaq9YBiGP9wMDI9qmg1`,
	)
	r := analyze(f, "x.test", "")
	if fd := find(r, "DNSSEC", SeverityPotentialConcern); fd == nil || !strings.Contains(fd.Evidence, "RSASHA1") {
		t.Errorf("expected weak algorithm warning: %+v", r.Findings)
	}
}

func TestScoreRules(t *testing.T) {
	if ComputeScore(nil) != nil {
		t.Error("no findings -> no score")
	}
	fs := []Finding{{Category: "SPF", Severity: SeverityConfirmedIssue}, {Category: "DMARC", Severity: SeverityConfirmedIssue},
		{Category: "CAA", Severity: SeverityConfirmedIssue}, {Category: "DNSSEC", Severity: SeverityConfirmedIssue},
		{Category: "DKIM", Severity: SeverityConfirmedIssue}, {Category: "SPF", Severity: SeverityConfirmedIssue}}
	if s := ComputeScore(fs); s.Value != 0 || s.Grade != "F" || s.Risk != 10 {
		t.Errorf("floor not applied: %+v", s)
	}
	s := ComputeScore([]Finding{{Category: "SPF", Severity: SeverityPotentialConcern}, {Category: "DKIM", Severity: SeverityUnableToVerify}})
	if s.Value != 93 || s.Grade != "A" || s.Coverage != 20 || !s.Partial {
		t.Errorf("score = %+v", s)
	}
}
