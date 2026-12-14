// Package investigate runs a domain investigation (record lookups plus an
// optional security analysis) and persists the result.
package investigate

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"dns-sentinel/internal/database"
	"dns-sentinel/internal/dns"
	"dns-sentinel/internal/security"
)

const maxParallelLookups = 4

type Options struct {
	Domain          string
	RecordTypes     []string
	Resolver        string
	DKIMSelector    string
	IncludeSecurity bool
	Timeout         time.Duration
	Retries         int
	Source          string // scan_history source label
}

// Lookup performs the requested queries concurrently (bounded) and logs each
// one to scan_history. It returns the record sets in the requested order.
func Lookup(db *database.DB, domain string, types []string, resolver string, timeout time.Duration, retries int, source string) []database.RecordSet {
	sets := make([]database.RecordSet, len(types))
	sem := make(chan struct{}, maxParallelLookups)
	var wg sync.WaitGroup
	for i, t := range types {
		wg.Add(1)
		go func(i int, t string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			name := domain
			res := dns.Resolve(name, t, resolver, timeout, retries)
			set := database.RecordSet{Type: res.QueryType, Answers: res.Answers}
			if res.Err != nil {
				set.Error = res.Err.Error()
				set.Answers = []dns.Answer{}
			} else {
				set.Rcode = res.Rcode
				set.LatencyMs = res.Latency.Milliseconds()
				db.Exec(`INSERT INTO scan_history (domain, query_type, server, latency_ms, rcode, records, source, scanned_at)
					VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
					domain, res.QueryType, res.Server, res.Latency.Milliseconds(), res.Rcode,
					strings.Join(res.Records, " | "), source, database.NowTS())
			}
			sets[i] = set
		}(i, t)
	}
	wg.Wait()
	return sets
}

// Run executes an investigation and stores it. The returned investigation has
// its ID populated.
func Run(db *database.DB, o Options) (*database.Investigation, error) {
	if len(o.RecordTypes) == 0 && !o.IncludeSecurity {
		return nil, fmt.Errorf("select at least one record type or enable the security analysis")
	}
	if o.Source == "" {
		o.Source = "api"
	}

	inv := &database.Investigation{
		Domain:       o.Domain,
		Resolver:     o.Resolver,
		DKIMSelector: o.DKIMSelector,
		RecordTypes:  o.RecordTypes,
		Records:      []database.RecordSet{},
		Findings:     []database.FindingRow{},
	}
	switch {
	case len(o.RecordTypes) > 0 && o.IncludeSecurity:
		inv.Kind = "full"
	case o.IncludeSecurity:
		inv.Kind = "security"
	default:
		inv.Kind = "lookup"
	}

	if len(o.RecordTypes) > 0 {
		inv.Records = Lookup(db, o.Domain, o.RecordTypes, o.Resolver, o.Timeout, o.Retries, o.Source)
	}

	if o.IncludeSecurity {
		rep := security.AnalyzeSecurity(o.Domain, o.DKIMSelector, o.Resolver, o.Timeout, o.Retries)
		for _, f := range rep.Findings {
			inv.Findings = append(inv.Findings, database.FindingRow{
				Domain: o.Domain, Severity: string(f.Severity), Category: f.Category,
				Description: f.Description, Evidence: f.Evidence, Remediation: f.Remediation,
			})
		}
		if rep.Score != nil {
			s, c := rep.Score.Value, rep.Score.Coverage
			inv.Score, inv.Coverage, inv.Grade = &s, &c, rep.Score.Grade
		}
	}

	id, err := db.SaveInvestigation(inv)
	if err != nil {
		return nil, fmt.Errorf("failed to store investigation: %w", err)
	}
	return db.GetInvestigation(id)
}
