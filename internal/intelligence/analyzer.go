package intelligence

import (
	"fmt"
	"time"

	"dns-sentinel/internal/dns"
)

type DomainOverview struct {
	Domain      string
	Nameservers []string
	MailServers []string
	SOARecord   string
	HasDNSSEC   bool
}

func GatherIntelligence(domain string, server string, timeout time.Duration, retries int) (*DomainOverview, []string) {
	overview := &DomainOverview{Domain: domain}
	var findings []string

	// NS Records
	nsRes := dns.Resolve(domain, "NS", server, timeout, retries)
	if nsRes.Err == nil && len(nsRes.Records) > 0 {
		overview.Nameservers = nsRes.Records
	} else {
		findings = append(findings, fmt.Sprintf("Unable to retrieve NS records: %v", nsRes.Err))
	}

	// MX Records
	mxRes := dns.Resolve(domain, "MX", server, timeout, retries)
	if mxRes.Err == nil && len(mxRes.Records) > 0 {
		overview.MailServers = mxRes.Records
	}

	// SOA Record
	soaRes := dns.Resolve(domain, "SOA", server, timeout, retries)
	if soaRes.Err == nil && len(soaRes.Records) > 0 {
		overview.SOARecord = soaRes.Records[0]
	}

	// DNSSEC Presence Check (Does not validate chain of trust, only checks presence)
	dnskeyRes := dns.Resolve(domain, "DNSKEY", server, timeout, retries)
	dsRes := dns.Resolve(domain, "DS", server, timeout, retries)

	if (dnskeyRes.Err == nil && len(dnskeyRes.Records) > 0) || (dsRes.Err == nil && len(dsRes.Records) > 0) {
		overview.HasDNSSEC = true
	}

	return overview, findings
}
