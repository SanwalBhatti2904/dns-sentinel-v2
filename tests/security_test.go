package tests

import (
	"strings"
	"testing"
	"time"

	"dns-sentinel/internal/security"
	"dns-sentinel/internal/testutil"
)

// TestAnalyzeSecurityMissingRecords verifies that a *registered* domain with no
// SPF and no DMARC records produces CRITICAL findings for both. It uses the
// local DNS fixture (no internet needed) so the result is deterministic; the
// earlier version queried a nonexistent domain, which under the v2 NXDOMAIN
// policy (see docs/CHANGES-v2.md) stops the analysis instead of reporting
// missing records.
func TestAnalyzeSecurityMissingRecords(t *testing.T) {
	fix := testutil.StartDNS(t,
		"missing-records.test. 300 IN A 192.0.2.10",
	)
	report := security.AnalyzeSecurity("missing-records.test", "", fix.Addr, 3*time.Second, 1)

	hasSPFIssue := false
	hasDMARCIssue := false
	for _, f := range report.Findings {
		if f.Category == "SPF" && f.Severity == security.SeverityConfirmedIssue {
			hasSPFIssue = true
		}
		if f.Category == "DMARC" && f.Severity == security.SeverityConfirmedIssue {
			hasDMARCIssue = true
		}
	}

	if !hasSPFIssue {
		t.Error("Expected CRITICAL severity for missing SPF")
	}
	if !hasDMARCIssue {
		t.Error("Expected CRITICAL severity for missing DMARC")
	}
}

// TestAnalyzeSecurityNXDOMAINStopsAnalysis verifies the v2 behavior: for a
// domain that does not exist at all, the analysis stops with a single
// DOMAIN/UNKNOWN finding instead of reporting SPF/DMARC as "missing".
func TestAnalyzeSecurityNXDOMAINStopsAnalysis(t *testing.T) {
	fix := testutil.StartDNS(t, "other.test. 300 IN A 192.0.2.1")
	report := security.AnalyzeSecurity("this-domain-does-not-exist.test", "", fix.Addr, 3*time.Second, 1)

	if len(report.Findings) != 1 {
		t.Fatalf("expected exactly 1 finding for NXDOMAIN, got %d: %+v", len(report.Findings), report.Findings)
	}
	f := report.Findings[0]
	if f.Category != "DOMAIN" || f.Severity != security.SeverityUnableToVerify {
		t.Errorf("expected DOMAIN/UNKNOWN finding, got %s/%s", f.Category, f.Severity)
	}
}

func TestAnalyzeSecurityWithDKIM(t *testing.T) {
	requireInternet(t)
	domain := "example.com"
	report := security.AnalyzeSecurity(domain, "google", "8.8.8.8", 3*time.Second, 1)

	for _, f := range report.Findings {
		if f.Category == "DKIM" {
			// If we provided a selector, it should attempt verification, not say "skipped"
			if strings.Contains(f.Description, "skipped") {
				t.Error("DKIM check should not be skipped when a selector is explicitly provided")
			}
		}
	}
}
