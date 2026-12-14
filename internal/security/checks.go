package security

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"dns-sentinel/internal/dns"
)

type Severity string

const (
	SeverityConfirmedIssue   Severity = "CRITICAL"
	SeverityPotentialConcern Severity = "WARNING"
	SeverityInformational    Severity = "INFO"
	SeverityUnableToVerify   Severity = "UNKNOWN"
)

// Categories evaluated by AnalyzeSecurity, in report order.
var Categories = []string{"SPF", "DMARC", "DKIM", "CAA", "DNSSEC"}

type Finding struct {
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	Description string   `json:"description"`
	Evidence    string   `json:"evidence,omitempty"`
	Remediation string   `json:"remediation"`
}

type SecurityReport struct {
	Domain   string    `json:"domain"`
	Resolver string    `json:"resolver"`
	Findings []Finding `json:"findings"`
	Score    *Score    `json:"score,omitempty"`
}

// lookupFailure converts a failed or unusable lookup into an UNKNOWN finding,
// so a network problem is never reported as a missing record.
func lookupFailure(category, what string, res *dns.Result) *Finding {
	if res.Err != nil {
		return &Finding{
			Severity:    SeverityUnableToVerify,
			Category:    category,
			Description: fmt.Sprintf("Could not verify %s: the DNS query failed.", what),
			Evidence:    res.Err.Error(),
			Remediation: "Check resolver connectivity and re-run the analysis.",
		}
	}
	if res.Rcode == "SERVFAIL" || res.Rcode == "REFUSED" {
		return &Finding{
			Severity:    SeverityUnableToVerify,
			Category:    category,
			Description: fmt.Sprintf("Could not verify %s: the resolver answered %s.", what, res.Rcode),
			Evidence:    "rcode=" + res.Rcode,
			Remediation: "Retry later or use a different resolver. SERVFAIL can also indicate a DNSSEC validation failure.",
		}
	}
	return nil
}

func AnalyzeSecurity(domain string, dkimSelector string, server string, timeout time.Duration, retries int) *SecurityReport {
	report := &SecurityReport{Domain: domain, Resolver: server}
	add := func(f Finding) { report.Findings = append(report.Findings, f) }

	// Resolve the TXT set once: it is the first query and tells us whether the name exists.
	txtRes := dns.Resolve(domain, "TXT", server, timeout, retries)
	if txtRes.Err == nil && txtRes.Rcode == "NXDOMAIN" {
		add(Finding{
			Severity:    SeverityUnableToVerify,
			Category:    "DOMAIN",
			Description: "The resolver reports that this domain does not exist (NXDOMAIN); the remaining checks are not meaningful.",
			Evidence:    "rcode=NXDOMAIN resolver=" + server,
			Remediation: "Verify the spelling of the domain and that it is registered and delegated.",
		})
		report.Score = ComputeScore(report.Findings)
		return report
	}

	checkSPF(report, txtRes)
	checkDMARC(report, domain, server, timeout, retries)
	checkDKIM(report, domain, dkimSelector, server, timeout, retries)
	checkCAA(report, domain, server, timeout, retries)
	checkDNSSEC(report, domain, server, timeout, retries)

	report.Score = ComputeScore(report.Findings)
	return report
}

// ---- SPF ----

func checkSPF(report *SecurityReport, txtRes *dns.Result) {
	add := func(f Finding) { report.Findings = append(report.Findings, f) }

	if f := lookupFailure("SPF", "SPF", txtRes); f != nil {
		add(*f)
		return
	}

	var spf []string
	for _, a := range txtRes.Answers {
		if a.Type == "TXT" && hasPrefixFold(a.Value, "v=spf1") {
			spf = append(spf, a.Value)
		}
	}

	switch {
	case len(spf) == 0:
		add(Finding{
			Severity:    SeverityConfirmedIssue,
			Category:    "SPF",
			Description: "No SPF record found for the domain.",
			Evidence:    fmt.Sprintf("%d TXT record(s) returned, none beginning with v=spf1", len(txtRes.Answers)),
			Remediation: "Publish a valid SPF TXT record to prevent email spoofing.",
		})
		return
	case len(spf) > 1:
		add(Finding{
			Severity:    SeverityConfirmedIssue,
			Category:    "SPF",
			Description: "Multiple SPF records are published. RFC 7208 requires exactly one; receivers treat this as a permanent error.",
			Evidence:    strings.Join(spf, " || "),
			Remediation: "Merge the records into a single v=spf1 TXT record.",
		})
		return
	}

	rec := spf[0]
	tokens := strings.Fields(strings.ToLower(rec))
	lookups, allQual, hasAll, hasRedirect, hasPtr := 0, "", false, false, false
	for _, t := range tokens[1:] {
		q := t
		if len(q) > 0 && strings.ContainsRune("+-~?", rune(q[0])) {
			q = q[1:]
		}
		switch {
		case q == "all":
			hasAll = true
			allQual = "+"
			if len(t) > 1 && strings.ContainsRune("+-~?", rune(t[0])) {
				allQual = string(t[0])
			}
		case strings.HasPrefix(q, "include:"), q == "a", strings.HasPrefix(q, "a:"), strings.HasPrefix(q, "a/"),
			q == "mx", strings.HasPrefix(q, "mx:"), strings.HasPrefix(q, "mx/"), strings.HasPrefix(q, "exists:"):
			lookups++
		case q == "ptr", strings.HasPrefix(q, "ptr:"):
			lookups++
			hasPtr = true
		case strings.HasPrefix(q, "redirect="):
			lookups++
			hasRedirect = true
		}
	}

	if lookups > 10 {
		add(Finding{
			Severity:    SeverityPotentialConcern,
			Category:    "SPF",
			Description: fmt.Sprintf("SPF record contains %d DNS-lookup mechanisms, exceeding the limit of 10 (nested includes would add more).", lookups),
			Evidence:    rec,
			Remediation: "Flatten the SPF record or use SPF macro services to reduce DNS lookups.",
		})
	}

	switch {
	case hasAll && allQual == "+":
		add(Finding{
			Severity:    SeverityConfirmedIssue,
			Category:    "SPF",
			Description: "SPF record ends in +all (or bare 'all'), which authorises every sender on the internet.",
			Evidence:    rec,
			Remediation: "Replace the terminating mechanism with -all (or ~all while rolling out).",
		})
	case hasAll && allQual == "?":
		add(Finding{
			Severity:    SeverityPotentialConcern,
			Category:    "SPF",
			Description: "SPF record ends in ?all (neutral), which gives receivers no policy signal.",
			Evidence:    rec,
			Remediation: "Move to ~all or -all once legitimate senders are enumerated.",
		})
	case !hasAll && !hasRedirect:
		add(Finding{
			Severity:    SeverityPotentialConcern,
			Category:    "SPF",
			Description: "SPF record has no terminating 'all' mechanism or redirect, so unlisted senders fall through to a neutral result.",
			Evidence:    rec,
			Remediation: "End the record with -all or ~all.",
		})
	default:
		policy := "redirect"
		if hasAll {
			policy = allQual + "all"
		}
		add(Finding{
			Severity:    SeverityInformational,
			Category:    "SPF",
			Description: fmt.Sprintf("SPF record is present (policy %s, %d lookup mechanism(s)). Presence alone does not prove that every legitimate sender is listed.", policy, lookups),
			Evidence:    rec,
			Remediation: "Review the authorised senders periodically; prefer -all once mail flows are verified.",
		})
	}

	if hasPtr {
		add(Finding{
			Severity:    SeverityInformational,
			Category:    "SPF",
			Description: "SPF record uses the 'ptr' mechanism, which RFC 7208 says SHOULD NOT be used.",
			Evidence:    rec,
			Remediation: "Replace ptr with explicit ip4/ip6, a or include mechanisms.",
		})
	}
}

// ---- DMARC ----

// parseTags parses "k=v; k2=v2" tag lists used by DMARC and DKIM records.
func parseTags(rec string) map[string]string {
	tags := map[string]string{}
	for _, part := range strings.Split(rec, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		tags[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	return tags
}

func checkDMARC(report *SecurityReport, domain, server string, timeout time.Duration, retries int) {
	add := func(f Finding) { report.Findings = append(report.Findings, f) }
	res := dns.Resolve("_dmarc."+domain, "TXT", server, timeout, retries)
	if f := lookupFailure("DMARC", "DMARC", res); f != nil {
		add(*f)
		return
	}

	var recs []string
	for _, a := range res.Answers {
		if a.Type == "TXT" && hasPrefixFold(a.Value, "v=dmarc1") {
			recs = append(recs, a.Value)
		}
	}

	switch {
	case len(recs) == 0:
		add(Finding{
			Severity:    SeverityConfirmedIssue,
			Category:    "DMARC",
			Description: "No DMARC record found at _dmarc." + domain,
			Evidence:    fmt.Sprintf("rcode=%s, %d TXT record(s) at _dmarc.%s", res.Rcode, len(res.Answers), domain),
			Remediation: "Publish a DMARC TXT record to protect the domain from unauthorized email use.",
		})
		return
	case len(recs) > 1:
		add(Finding{
			Severity:    SeverityConfirmedIssue,
			Category:    "DMARC",
			Description: "Multiple DMARC records are published; receivers ignore all of them, so no policy is effective.",
			Evidence:    strings.Join(recs, " || "),
			Remediation: "Keep exactly one v=DMARC1 record.",
		})
		return
	}

	rec := recs[0]
	tags := parseTags(rec)
	policy := strings.ToLower(tags["p"])

	switch policy {
	case "none":
		add(Finding{
			Severity:    SeverityPotentialConcern,
			Category:    "DMARC",
			Description: "DMARC policy is set to 'none' (monitoring only).",
			Evidence:    rec,
			Remediation: "Consider upgrading DMARC policy to 'quarantine' or 'reject' after verifying legitimate mail flows.",
		})
	case "quarantine", "reject":
		add(Finding{
			Severity:    SeverityInformational,
			Category:    "DMARC",
			Description: fmt.Sprintf("DMARC policy is '%s'. Effectiveness still depends on correct SPF/DKIM alignment.", policy),
			Evidence:    rec,
			Remediation: "Monitor aggregate reports to confirm legitimate mail passes alignment.",
		})
	default:
		add(Finding{
			Severity:    SeverityPotentialConcern,
			Category:    "DMARC",
			Description: "DMARC record has a missing or invalid p= tag, so it is not a valid policy.",
			Evidence:    rec,
			Remediation: "Set p=none, p=quarantine or p=reject.",
		})
	}

	if sp := strings.ToLower(tags["sp"]); sp == "none" && (policy == "quarantine" || policy == "reject") {
		add(Finding{
			Severity:    SeverityPotentialConcern,
			Category:    "DMARC",
			Description: "Subdomain policy sp=none weakens the enforced domain policy for subdomains.",
			Evidence:    rec,
			Remediation: "Remove sp= or set it to quarantine/reject.",
		})
	}
	if pct, ok := tags["pct"]; ok {
		if n, err := strconv.Atoi(pct); err == nil && n < 100 && policy != "none" {
			add(Finding{
				Severity:    SeverityPotentialConcern,
				Category:    "DMARC",
				Description: fmt.Sprintf("DMARC policy applies to only %d%% of messages (pct=%d).", n, n),
				Evidence:    rec,
				Remediation: "Raise pct to 100 once the rollout is verified.",
			})
		}
	}
	if tags["rua"] == "" {
		add(Finding{
			Severity:    SeverityInformational,
			Category:    "DMARC",
			Description: "No aggregate report address (rua=) is configured, so DMARC failures will not be reported.",
			Evidence:    rec,
			Remediation: "Add a rua=mailto: address to receive aggregate reports.",
		})
	}
}

// ---- DKIM ----

func checkDKIM(report *SecurityReport, domain, selector, server string, timeout time.Duration, retries int) {
	add := func(f Finding) { report.Findings = append(report.Findings, f) }
	if selector == "" {
		add(Finding{
			Severity:    SeverityUnableToVerify,
			Category:    "DKIM",
			Description: "DKIM check skipped. No selector provided.",
			Remediation: "Run the analyzer again with a DKIM selector (--dkim-selector on the CLI) to verify DKIM.",
		})
		return
	}

	name := fmt.Sprintf("%s._domainkey.%s", selector, domain)
	res := dns.Resolve(name, "TXT", server, timeout, retries)
	if f := lookupFailure("DKIM", "DKIM", res); f != nil {
		add(*f)
		return
	}

	var rec string
	for _, a := range res.Answers {
		if a.Type == "TXT" && (strings.Contains(a.Value, "v=DKIM1") || strings.Contains(a.Value, "k=rsa")) {
			rec = a.Value
			break
		}
	}
	if rec == "" {
		add(Finding{
			Severity:    SeverityConfirmedIssue,
			Category:    "DKIM",
			Description: fmt.Sprintf("No valid DKIM record found for selector '%s'.", selector),
			Evidence:    fmt.Sprintf("queried %s: rcode=%s, %d TXT record(s)", name, res.Rcode, len(res.Answers)),
			Remediation: "Ensure the DKIM selector is correct and the public key is published in DNS.",
		})
		return
	}

	tags := parseTags(rec)
	p := strings.ReplaceAll(tags["p"], " ", "")
	switch {
	case p == "":
		add(Finding{
			Severity:    SeverityPotentialConcern,
			Category:    "DKIM",
			Description: fmt.Sprintf("DKIM record for selector '%s' has an empty p= value, meaning the key has been revoked.", selector),
			Evidence:    truncate(rec, 300),
			Remediation: "Publish a new key or stop signing with this selector.",
		})
		return
	}

	keyType := strings.ToLower(tags["k"])
	if keyType == "" {
		keyType = "rsa"
	}
	bits := 0
	if keyType == "rsa" {
		if der, err := base64.StdEncoding.DecodeString(p); err == nil {
			if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
				if rk, ok := pub.(*rsa.PublicKey); ok {
					bits = rk.N.BitLen()
				}
			}
		}
	}

	switch {
	case bits > 0 && bits < 1024:
		add(Finding{
			Severity:    SeverityPotentialConcern,
			Category:    "DKIM",
			Description: fmt.Sprintf("DKIM key for selector '%s' is %d-bit RSA, below the 1024-bit minimum in RFC 8301.", selector, bits),
			Evidence:    truncate(rec, 300),
			Remediation: "Rotate to a 2048-bit RSA (or Ed25519) key.",
		})
	case bits >= 1024 && bits < 2048:
		add(Finding{
			Severity:    SeverityInformational,
			Category:    "DKIM",
			Description: fmt.Sprintf("DKIM record found for selector '%s' with a %d-bit RSA key; 2048-bit is recommended.", selector, bits),
			Evidence:    truncate(rec, 300),
			Remediation: "Plan a rotation to a 2048-bit key.",
		})
	default:
		desc := fmt.Sprintf("DKIM record found for selector '%s' (key type %s", selector, keyType)
		if bits > 0 {
			desc += fmt.Sprintf(", %d-bit", bits)
		}
		desc += "). A published key does not prove that outbound mail is actually signed."
		add(Finding{
			Severity:    SeverityInformational,
			Category:    "DKIM",
			Description: desc,
			Evidence:    truncate(rec, 300),
			Remediation: "Verify signing on real messages and rotate keys periodically.",
		})
	}

	if strings.Contains(strings.ToLower(tags["t"]), "y") {
		add(Finding{
			Severity:    SeverityPotentialConcern,
			Category:    "DKIM",
			Description: "DKIM record has the testing flag (t=y); verifiers may treat failures as non-fatal.",
			Evidence:    truncate(rec, 300),
			Remediation: "Remove t=y once DKIM signing is verified.",
		})
	}
}

// ---- CAA ----

func checkCAA(report *SecurityReport, domain, server string, timeout time.Duration, retries int) {
	add := func(f Finding) { report.Findings = append(report.Findings, f) }
	res := dns.Resolve(domain, "CAA", server, timeout, retries)
	if f := lookupFailure("CAA", "CAA", res); f != nil {
		add(*f)
		return
	}
	if len(res.Answers) == 0 {
		add(Finding{
			Severity:    SeverityPotentialConcern,
			Category:    "CAA",
			Description: "No CAA (Certificate Authority Authorization) records found.",
			Evidence:    "rcode=" + res.Rcode + ", 0 CAA records at the domain apex",
			Remediation: "Publish CAA records to specify which Certificate Authorities are allowed to issue certificates for this domain.",
		})
		return
	}
	vals := make([]string, 0, len(res.Answers))
	for _, a := range res.Answers {
		vals = append(vals, a.Value)
	}
	add(Finding{
		Severity:    SeverityInformational,
		Category:    "CAA",
		Description: "CAA records are present, restricting certificate issuance.",
		Evidence:    strings.Join(vals, " | "),
		Remediation: "Periodically review CAA records to ensure authorized CAs are still correct.",
	})
}

// ---- DNSSEC ----

var weakDNSSECAlgorithms = map[int]string{1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1"}

func checkDNSSEC(report *SecurityReport, domain, server string, timeout time.Duration, retries int) {
	add := func(f Finding) { report.Findings = append(report.Findings, f) }
	key := dns.Resolve(domain, "DNSKEY", server, timeout, retries)
	ds := dns.Resolve(domain, "DS", server, timeout, retries)

	if key.Err != nil && ds.Err != nil {
		add(*lookupFailure("DNSSEC", "DNSSEC", key))
		return
	}
	if f := lookupFailure("DNSSEC", "DNSSEC", key); f != nil && len(ds.Answers) == 0 {
		add(*f)
		return
	}

	if len(key.Answers) == 0 && len(ds.Answers) == 0 {
		add(Finding{
			Severity:    SeverityPotentialConcern,
			Category:    "DNSSEC",
			Description: "No DNSSEC records found.",
			Evidence:    fmt.Sprintf("DNSKEY rcode=%s (0 records), DS rcode=%s (0 records)", key.Rcode, ds.Rcode),
			Remediation: "Consider enabling DNSSEC to protect against DNS spoofing and cache poisoning.",
		})
		return
	}

	add(Finding{
		Severity:    SeverityInformational,
		Category:    "DNSSEC",
		Description: "DNSSEC records (DNSKEY/DS) are present.",
		Evidence:    fmt.Sprintf("%d DNSKEY record(s), %d DS record(s)", len(key.Answers), len(ds.Answers)),
		Remediation: "Ensure DNSSEC is fully validated by resolvers. Note: Presence does not guarantee chain of trust validation.",
	})

	weak := map[string]bool{}
	for _, a := range key.Answers {
		if alg := nthField(a.Value, 2); alg >= 0 {
			if name, bad := weakDNSSECAlgorithms[alg]; bad {
				weak[fmt.Sprintf("%s(%d)", name, alg)] = true
			}
		}
	}
	if len(weak) > 0 {
		names := make([]string, 0, len(weak))
		for n := range weak {
			names = append(names, n)
		}
		sort.Strings(names)
		add(Finding{
			Severity:    SeverityPotentialConcern,
			Category:    "DNSSEC",
			Description: "DNSKEY uses algorithm(s) that RFC 8624 deprecates or advises against for signing.",
			Evidence:    strings.Join(names, ", "),
			Remediation: "Roll the zone to ECDSAP256SHA256 (13) or ED25519 (15).",
		})
	}
	for _, a := range ds.Answers {
		if nthField(a.Value, 2) == 1 {
			add(Finding{
				Severity:    SeverityInformational,
				Category:    "DNSSEC",
				Description: "DS record uses digest type 1 (SHA-1), which is not recommended for new delegations.",
				Evidence:    truncate(a.Value, 200),
				Remediation: "Publish a SHA-256 (digest type 2) DS record at the registrar.",
			})
			break
		}
	}
}

// ---- helpers ----

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func nthField(value string, n int) int {
	f := strings.Fields(value)
	if len(f) <= n {
		return -1
	}
	v, err := strconv.Atoi(f[n])
	if err != nil {
		return -1
	}
	return v
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
