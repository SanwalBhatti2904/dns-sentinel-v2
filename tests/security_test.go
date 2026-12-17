package tests

import (
	"strings"
	"testing"
	"time"

	"dns-sentinel/internal/security"
)

func TestAnalyzeSecurityMissingRecords(t *testing.T) {
	requireInternet(t)
	// Use a randomly generated domain that shouldn't exist: the analyzer must
	// stop after the DOMAIN finding instead of reporting every category as
	// missing (mirrors TestNXDOMAINStopsAnalysis in internal/security).
	domain := "this-domain-does-not-exist-12345.com"
	report := security.AnalyzeSecurity(domain, "", "1.1.1.1", 3*time.Second, 1)

	domainUnknown := false
	for _, f := range report.Findings {
		if f.Category == "DOMAIN" && f.Severity == security.SeverityUnableToVerify {
			domainUnknown = true
		}
		if (f.Category == "SPF" || f.Category == "DMARC") && f.Severity == security.SeverityConfirmedIssue {
			t.Errorf("unexpected CRITICAL %s finding for a non-existent domain", f.Category)
		}
	}

	if !domainUnknown {
		t.Error("Expected an UNKNOWN DOMAIN finding for a non-existent domain")
	}
	if report.Score != nil {
		t.Error("no posture score may be reported for a non-existent domain")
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
