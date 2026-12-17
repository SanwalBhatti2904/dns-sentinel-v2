package dns

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Answer is a structured view of one resource record in a DNS answer section.
type Answer struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Class string `json:"class"`
	TTL   uint32 `json:"ttl"`
	Value string `json:"value"`
}

// Result is the outcome of a single DNS query.
//
// Records keeps the original presentation-format strings (used by the CLI and
// by change detection); Answers carries the same data in structured form.
type Result struct {
	Domain    string
	QueryType string
	Server    string
	Latency   time.Duration
	Rcode     string
	Records   []string
	Answers   []Answer
	UsedTCP   bool
	Err       error
}

// SupportedTypes lists the record types DNS Sentinel can query, in display order.
var SupportedTypes = []string{
	"A", "AAAA", "MX", "NS", "TXT", "CAA", "SOA", "PTR", "SRV",
	"CNAME", "DNSKEY", "DS", "RRSIG", "NSEC", "NSEC3",
}

var recordTypes = map[string]uint16{
	"A": dns.TypeA, "AAAA": dns.TypeAAAA, "MX": dns.TypeMX,
	"NS": dns.TypeNS, "TXT": dns.TypeTXT, "CAA": dns.TypeCAA,
	"SOA": dns.TypeSOA, "PTR": dns.TypePTR, "SRV": dns.TypeSRV,
	"CNAME": dns.TypeCNAME, "DNSKEY": dns.TypeDNSKEY, "DS": dns.TypeDS,
	"RRSIG": dns.TypeRRSIG, "NSEC": dns.TypeNSEC, "NSEC3": dns.TypeNSEC3,
}

func TypeFromString(s string) (uint16, error) {
	s = strings.ToUpper(s)
	if t, ok := recordTypes[s]; ok {
		return t, nil
	}
	return 0, fmt.Errorf("unsupported record type: %s", s)
}

// NormalizeServer returns host:port for a resolver given as "1.1.1.1",
// "1.1.1.1:53", "2606:4700:4700::1111" or "[2606:4700:4700::1111]:53".
func NormalizeServer(server string) string {
	server = strings.TrimSpace(server)
	if _, _, err := net.SplitHostPort(server); err == nil {
		return server
	}
	server = strings.TrimSuffix(strings.TrimPrefix(server, "["), "]")
	return net.JoinHostPort(server, "53")
}

func Resolve(domain, qTypeStr, server string, timeout time.Duration, retries int) *Result {
	res := &Result{
		Domain:    domain,
		QueryType: strings.ToUpper(qTypeStr),
		Server:    server,
		Records:   []string{},
		Answers:   []Answer{},
	}

	qType, err := TypeFromString(res.QueryType)
	if err != nil {
		res.Err = err
		return res
	}

	addr := NormalizeServer(server)

	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), qType)
	msg.RecursionDesired = true
	// Advertise a larger UDP payload so DNSSEC-sized answers usually fit.
	msg.SetEdns0(1232, true)

	client := &dns.Client{Timeout: timeout}

	var r *dns.Msg
	var rtt time.Duration

	for attempt := 0; attempt <= retries; attempt++ {
		r, rtt, err = client.Exchange(msg, addr)
		if err == nil {
			break
		}
	}

	if err != nil {
		res.Err = fmt.Errorf("resolution failed after %d retries: %w", retries, err)
		return res
	}

	// A truncated UDP answer is incomplete: repeat the query over TCP.
	if r.Truncated {
		tcp := &dns.Client{Net: "tcp", Timeout: timeout}
		r2, rtt2, terr := tcp.Exchange(msg, addr)
		if terr != nil {
			res.Err = fmt.Errorf("response was truncated and the TCP retry failed: %w", terr)
			return res
		}
		r, rtt = r2, rtt+rtt2
		res.UsedTCP = true
	}

	res.Latency = rtt
	res.Rcode = dns.RcodeToString[r.Rcode]

	for _, ans := range r.Answer {
		res.Records = append(res.Records, ans.String())
		res.Answers = append(res.Answers, toAnswer(ans))
	}

	return res
}

func toAnswer(rr dns.RR) Answer {
	h := rr.Header()
	value := strings.TrimPrefix(rr.String(), h.String())
	if txt, ok := rr.(*dns.TXT); ok {
		// Join the character-strings of a TXT record for readable display and parsing.
		value = strings.Join(txt.Txt, "")
	}
	return Answer{
		Name:  h.Name,
		Type:  dns.TypeToString[h.Rrtype],
		Class: dns.ClassToString[h.Class],
		TTL:   h.Ttl,
		Value: strings.TrimSpace(value),
	}
}

// ValidateDomain normalises and validates a host name used as a query name.
func ValidateDomain(input string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(input))
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return "", fmt.Errorf("domain is required")
	}
	if len(d) > 253 {
		return "", fmt.Errorf("domain is longer than 253 characters")
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" {
			return "", fmt.Errorf("domain contains an empty label")
		}
		if len(label) > 63 {
			return "", fmt.Errorf("label %q is longer than 63 characters", label)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("label %q must not start or end with a hyphen", label)
		}
		for _, c := range label {
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '*'
			if !ok {
				if c > 127 {
					return "", fmt.Errorf("domain contains non-ASCII characters; use the punycode (xn--) form")
				}
				return "", fmt.Errorf("domain contains invalid character %q", c)
			}
		}
	}
	return d, nil
}

// NormalizeQueryName validates the name and, for PTR queries, converts an IP
// address into its reverse-lookup name.
func NormalizeQueryName(input, qtype string) (string, error) {
	in := strings.TrimSpace(input)
	if strings.EqualFold(qtype, "PTR") {
		if ip := net.ParseIP(in); ip != nil {
			rev, err := dns.ReverseAddr(ip.String())
			if err != nil {
				return "", err
			}
			return strings.TrimSuffix(rev, "."), nil
		}
	}
	return ValidateDomain(in)
}

// ValidateResolver accepts an IPv4/IPv6 literal or host name with an optional
// port and returns it in canonical host:port form.
func ValidateResolver(input string) (string, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return "", fmt.Errorf("resolver is required")
	}
	if len(s) > 255 {
		return "", fmt.Errorf("resolver value is too long")
	}
	host, port := s, "53"
	if h, p, err := net.SplitHostPort(s); err == nil {
		host, port = h, p
	} else {
		host = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	}
	pn, err := strconv.Atoi(port)
	if err != nil || pn < 1 || pn > 65535 {
		return "", fmt.Errorf("resolver port must be between 1 and 65535")
	}
	if net.ParseIP(host) == nil {
		if _, err := ValidateDomain(host); err != nil {
			return "", fmt.Errorf("resolver must be an IP address or host name")
		}
	}
	return net.JoinHostPort(host, port), nil
}

// IsDNSSECMetadata reports whether a record of type rrType is DNSSEC
// bookkeeping (RRSIG, NSEC, NSEC3) that merely accompanies the answer to a
// query for qtype. Signatures and expiry times change on every query (some
// providers sign on the fly), so they must not count as changes of the data
// itself. When the user queries one of those types explicitly it is data.
func IsDNSSECMetadata(rrType, qtype string) bool {
	rrType = strings.ToUpper(rrType)
	switch rrType {
	case "RRSIG", "NSEC", "NSEC3":
		return !strings.EqualFold(rrType, qtype)
	}
	return false
}
