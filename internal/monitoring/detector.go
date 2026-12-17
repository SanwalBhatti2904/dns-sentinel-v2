package monitoring

import (
	"database/sql"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"dns-sentinel/internal/database"
	"dns-sentinel/internal/dns"
)

type ChangeType string

const (
	ChangeAdded    ChangeType = "ADDED"
	ChangeRemoved  ChangeType = "REMOVED"
	ChangeModified ChangeType = "MODIFIED"
)

// AlertHook is called after an alert row has been written.
type AlertHook func(domain, message, severity string)

// DetectAndRecordChanges logs the scan and records a change + alert when the
// record set differs from the previous scan of the same name, type and resolver.
func DetectAndRecordChanges(db *sql.DB, res *dns.Result) error {
	return DetectAndRecordChangesFor(db, res, "monitor", nil)
}

func DetectAndRecordChangesFor(db *sql.DB, res *dns.Result, source string, hook AlertHook) error {
	recordsStr := strings.Join(res.Records, " | ")
	r, err := db.Exec(`
		INSERT INTO scan_history (domain, query_type, server, latency_ms, rcode, records, source, scanned_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, res.Domain, res.QueryType, res.Server, res.Latency.Milliseconds(), res.Rcode, recordsStr, source, database.NowTS())
	if err != nil {
		return fmt.Errorf("failed to log scan history: %w", err)
	}
	newID, _ := r.LastInsertId()

	// A SERVFAIL/REFUSED answer says nothing about the zone contents: never diff it.
	if res.Rcode != "NOERROR" && res.Rcode != "NXDOMAIN" {
		return nil
	}

	var oldRecordsStr sql.NullString
	err = db.QueryRow(`
		SELECT records FROM scan_history
		WHERE domain = ? AND query_type = ? AND server = ? AND id < ? AND rcode IN ('NOERROR','NXDOMAIN')
		ORDER BY id DESC LIMIT 1
	`, res.Domain, res.QueryType, res.Server, newID).Scan(&oldRecordsStr)
	if err == sql.ErrNoRows {
		return nil // first scan: nothing to compare against
	}
	if err != nil {
		return fmt.Errorf("failed to fetch previous scan: %w", err)
	}

	oldRecords := dropDNSSECMetadata(splitRecords(oldRecordsStr.String), res.QueryType)
	newRecords := dropDNSSECMetadata(splitRecords(recordsStr), res.QueryType)

	added, removed := compareRecords(oldRecords, newRecords)

	switch {
	case len(added) > 0 && len(removed) > 0:
		return recordChange(db, res.Domain, res.QueryType, ChangeModified, oldRecordsStr.String, recordsStr, hook)
	case len(added) > 0:
		return recordChange(db, res.Domain, res.QueryType, ChangeAdded, oldRecordsStr.String, recordsStr, hook)
	case len(removed) > 0:
		return recordChange(db, res.Domain, res.QueryType, ChangeRemoved, oldRecordsStr.String, recordsStr, hook)
	}
	return nil
}

// dropDNSSECMetadata removes RRSIG/NSEC/NSEC3 records that accompany an
// answer for another type: their signatures change on every query.
func dropDNSSECMetadata(records []string, qtype string) []string {
	out := make([]string, 0, len(records))
	for _, rr := range records {
		if dns.IsDNSSECMetadata(rrTypeOf(rr), qtype) {
			continue
		}
		out = append(out, rr)
	}
	return out
}

// rrTypeOf extracts the type from a presentation-format record
// ("name ttl class TYPE rdata" or, without a TTL, "name class TYPE rdata").
func rrTypeOf(rr string) string {
	f := strings.Fields(rr)
	if len(f) >= 4 {
		if _, err := strconv.ParseUint(f[1], 10, 32); err == nil {
			return f[3]
		}
	}
	if len(f) >= 3 {
		return f[2]
	}
	return ""
}

func splitRecords(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, " | ")
}

// NormalizeRR drops the TTL from a presentation-format record. Caching
// resolvers return a decreasing TTL on every query, which must not look like
// a change in the zone.
func NormalizeRR(rr string) string {
	f := strings.Fields(rr)
	if len(f) >= 5 {
		if _, err := strconv.ParseUint(f[1], 10, 32); err == nil {
			return strings.Join(append([]string{f[0]}, f[2:]...), " ")
		}
	}
	return strings.Join(f, " ")
}

func compareRecords(old, new []string) (added, removed []string) {
	oldMap := make(map[string]bool)
	newMap := make(map[string]bool)

	for _, r := range old {
		oldMap[NormalizeRR(r)] = true
	}
	for _, r := range new {
		newMap[NormalizeRR(r)] = true
	}

	for r := range newMap {
		if !oldMap[r] {
			added = append(added, r)
		}
	}
	for r := range oldMap {
		if !newMap[r] {
			removed = append(removed, r)
		}
	}

	sort.Strings(added)
	sort.Strings(removed)
	return
}

func recordChange(db *sql.DB, domain, qType string, changeType ChangeType, oldRec, newRec string, hook AlertHook) error {
	now := database.NowTS()
	_, err := db.Exec(`
		INSERT INTO change_history (domain, query_type, change_type, old_records, new_records, detected_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, domain, qType, changeType, oldRec, newRec, now)
	if err != nil {
		return err
	}

	severity := "INFO"
	if changeType == ChangeRemoved {
		severity = "WARNING"
	}

	msg := fmt.Sprintf("DNS Record %s: %s (%s)", changeType, domain, qType)
	if _, err = db.Exec(`INSERT INTO alerts (domain, message, severity, created_at) VALUES (?, ?, ?, ?)`, domain, msg, severity, now); err != nil {
		return err
	}
	if hook != nil {
		hook(domain, msg, severity)
	}
	return nil
}
