package database

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"dns-sentinel/internal/dns"
)

var ErrNotFound = errors.New("not found")

// RecordSet is the stored result of one record-type query inside an investigation.
type RecordSet struct {
	Type      string       `json:"type"`
	Rcode     string       `json:"rcode"`
	LatencyMs int64        `json:"latency_ms"`
	Answers   []dns.Answer `json:"answers"`
	Error     string       `json:"error,omitempty"`
}

type FindingRow struct {
	ID              int    `json:"id"`
	InvestigationID int    `json:"investigation_id"`
	Domain          string `json:"domain"`
	Severity        string `json:"severity"`
	Category        string `json:"category"`
	Description     string `json:"description"`
	Evidence        string `json:"evidence"`
	Remediation     string `json:"remediation"`
	CreatedAt       string `json:"created_at"`
}

type Investigation struct {
	ID           int          `json:"id"`
	Domain       string       `json:"domain"`
	Kind         string       `json:"kind"`
	Resolver     string       `json:"resolver"`
	DKIMSelector string       `json:"dkim_selector"`
	RecordTypes  []string     `json:"record_types"`
	Records      []RecordSet  `json:"records"`
	Findings     []FindingRow `json:"findings"`
	Score        *int         `json:"score"`
	Risk         *float64     `json:"risk"`
	Grade        string       `json:"grade"`
	Coverage     *int         `json:"coverage"`
	Critical     int          `json:"critical_count"`
	Warning      int          `json:"warning_count"`
	Info         int          `json:"info_count"`
	Unknown      int          `json:"unknown_count"`
	Notes        string       `json:"notes"`
	Tags         []string     `json:"tags"`
	CreatedAt    string       `json:"created_at"`
}

func RiskFromScore(score *int) *float64 {
	if score == nil {
		return nil
	}
	r := float64(100-*score) / 10
	return &r
}

func iso(t sql.NullTime) string { return NullTimeString(t) }

// SaveInvestigation stores the investigation and its findings atomically.
func (d *DB) SaveInvestigation(inv *Investigation) (int, error) {
	recJSON, err := json.Marshal(inv.Records)
	if err != nil {
		return 0, err
	}
	for _, f := range inv.Findings {
		switch f.Severity {
		case "CRITICAL":
			inv.Critical++
		case "WARNING":
			inv.Warning++
		case "INFO":
			inv.Info++
		default:
			inv.Unknown++
		}
	}
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	now := NowTS()
	res, err := tx.Exec(`INSERT INTO investigations
		(domain, kind, resolver, dkim_selector, record_types, records_json, score, coverage, grade,
		 critical_count, warning_count, info_count, unknown_count, notes, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		inv.Domain, inv.Kind, inv.Resolver, inv.DKIMSelector, strings.Join(inv.RecordTypes, ","), string(recJSON),
		inv.Score, inv.Coverage, nullStr(inv.Grade), inv.Critical, inv.Warning, inv.Info, inv.Unknown, inv.Notes, now)
	if err != nil {
		return 0, err
	}
	id64, _ := res.LastInsertId()
	id := int(id64)
	for _, f := range inv.Findings {
		if _, err := tx.Exec(`INSERT INTO security_findings
			(investigation_id, domain, severity, category, description, evidence, remediation, created_at)
			VALUES (?,?,?,?,?,?,?,?)`,
			id, inv.Domain, f.Severity, f.Category, f.Description, f.Evidence, f.Remediation, now); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

func nullStr(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

const invCols = `id, domain, kind, resolver, dkim_selector, record_types, records_json, score, coverage,
	COALESCE(grade,''), critical_count, warning_count, info_count, unknown_count, notes, created_at`

const invColsAliased = `i.id, i.domain, i.kind, i.resolver, i.dkim_selector, i.record_types, i.records_json, i.score, i.coverage,
	COALESCE(i.grade,''), i.critical_count, i.warning_count, i.info_count, i.unknown_count, i.notes, i.created_at`

func scanInvestigation(sc interface{ Scan(...interface{}) error }, withRecords bool) (*Investigation, error) {
	var inv Investigation
	var types, recJSON string
	var score, coverage sql.NullInt64
	var created sql.NullTime
	if err := sc.Scan(&inv.ID, &inv.Domain, &inv.Kind, &inv.Resolver, &inv.DKIMSelector, &types, &recJSON,
		&score, &coverage, &inv.Grade, &inv.Critical, &inv.Warning, &inv.Info, &inv.Unknown, &inv.Notes, &created); err != nil {
		return nil, err
	}
	inv.RecordTypes = []string{}
	if types != "" {
		inv.RecordTypes = strings.Split(types, ",")
	}
	if score.Valid {
		v := int(score.Int64)
		inv.Score = &v
		inv.Risk = RiskFromScore(&v)
	}
	if coverage.Valid {
		v := int(coverage.Int64)
		inv.Coverage = &v
	}
	inv.CreatedAt = iso(created)
	inv.Tags, inv.Findings = []string{}, []FindingRow{}
	inv.Records = []RecordSet{}
	if withRecords {
		_ = json.Unmarshal([]byte(recJSON), &inv.Records)
	}
	return &inv, nil
}

// GetInvestigation loads one investigation with records, findings and tags.
func (d *DB) GetInvestigation(id int) (*Investigation, error) {
	inv, err := scanInvestigation(d.QueryRow(`SELECT `+invCols+` FROM investigations WHERE id = ?`, id), true)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if inv.Tags, err = d.tagsFor(id); err != nil {
		return nil, err
	}
	rows, err := d.Query(`SELECT id, investigation_id, domain, severity, category, description, evidence, remediation, created_at
		FROM security_findings WHERE investigation_id = ?
		ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'WARNING' THEN 1 WHEN 'INFO' THEN 2 ELSE 3 END, id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		inv.Findings = append(inv.Findings, *f)
	}
	return inv, rows.Err()
}

func scanFinding(sc interface{ Scan(...interface{}) error }) (*FindingRow, error) {
	var f FindingRow
	var created sql.NullTime
	if err := sc.Scan(&f.ID, &f.InvestigationID, &f.Domain, &f.Severity, &f.Category, &f.Description, &f.Evidence, &f.Remediation, &created); err != nil {
		return nil, err
	}
	f.CreatedAt = iso(created)
	return &f, nil
}

func (d *DB) tagsFor(id int) ([]string, error) {
	rows, err := d.Query(`SELECT tag FROM investigation_tags WHERE investigation_id = ? ORDER BY tag`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tags := []string{}
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		tags = append(tags, t)
	}
	return tags, rows.Err()
}

var tagRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_:.\-]{0,31}$`)

// NormalizeTags lower-cases, validates and de-duplicates tags.
func NormalizeTags(in []string) ([]string, error) {
	seen := map[string]bool{}
	out := []string{}
	for _, t := range in {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" {
			continue
		}
		if !tagRe.MatchString(t) {
			return nil, fmt.Errorf("invalid tag %q: use up to 32 letters, digits, '-', '_', ':' or '.'", t)
		}
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	if len(out) > 10 {
		return nil, fmt.Errorf("at most 10 tags are allowed")
	}
	sort.Strings(out)
	return out, nil
}

func (d *DB) SetTags(id int, tags []string) error {
	tags, err := NormalizeTags(tags)
	if err != nil {
		return err
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM investigations WHERE id = ?`, id).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	if _, err := tx.Exec(`DELETE FROM investigation_tags WHERE investigation_id = ?`, id); err != nil {
		return err
	}
	for _, t := range tags {
		if _, err := tx.Exec(`INSERT INTO investigation_tags (investigation_id, tag) VALUES (?, ?)`, id, t); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (d *DB) SetNotes(id int, notes string) error {
	if len(notes) > 4000 {
		return fmt.Errorf("notes are limited to 4000 characters")
	}
	res, err := d.Exec(`UPDATE investigations SET notes = ? WHERE id = ?`, notes, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (d *DB) DeleteInvestigation(id int) error {
	res, err := d.Exec(`DELETE FROM investigations WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- filtering helpers ----

// Filter is the shared query filter for list endpoints.
type Filter struct {
	Q        string // free-text (domain substring)
	Domain   string // exact domain
	Type     string
	Rcode    string
	Server   string
	Source   string
	Severity string
	Category string
	Tag      string
	From, To string // canonical timestamps (TSLayout)
	Sort     string
	Desc     bool
	Limit    int
	Offset   int
}

type where struct {
	parts []string
	args  []interface{}
}

func (w *where) add(cond string, args ...interface{}) {
	w.parts = append(w.parts, cond)
	w.args = append(w.args, args...)
}

func (w *where) sql() string {
	if len(w.parts) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(w.parts, " AND ")
}

func likeEscape(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(s) + "%"
}

func orderBy(sortKey string, allowed map[string]string, def string, desc bool) string {
	col, ok := allowed[sortKey]
	if !ok {
		col = def
	}
	dir := "ASC"
	if desc {
		dir = "DESC"
	}
	return " ORDER BY " + col + " " + dir
}

func clampLimit(l, def, max int) int {
	if l <= 0 {
		return def
	}
	if l > max {
		return max
	}
	return l
}

// ListInvestigations returns summaries (no record payload) and the total match count.
func (d *DB) ListInvestigations(f Filter) ([]*Investigation, int, error) {
	var w where
	if f.Q != "" {
		w.add(`i.domain LIKE ? ESCAPE '\'`, likeEscape(strings.ToLower(f.Q)))
	}
	if f.Domain != "" {
		w.add(`i.domain = ?`, f.Domain)
	}
	if f.Tag != "" {
		w.add(`EXISTS (SELECT 1 FROM investigation_tags t WHERE t.investigation_id = i.id AND t.tag = ?)`, f.Tag)
	}
	if f.Severity != "" {
		w.add(`EXISTS (SELECT 1 FROM security_findings s WHERE s.investigation_id = i.id AND s.severity = ?)`, f.Severity)
	}
	if f.Source != "" { // kind
		w.add(`i.kind = ?`, f.Source)
	}
	if f.From != "" {
		w.add(`i.created_at >= ?`, f.From)
	}
	if f.To != "" {
		w.add(`i.created_at <= ?`, f.To)
	}

	var total int
	if err := d.QueryRow(`SELECT COUNT(*) FROM investigations i`+w.sql(), w.args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	order := orderBy(f.Sort, map[string]string{
		"created_at": "i.created_at", "domain": "i.domain", "score": "i.score", "critical": "i.critical_count", "id": "i.id",
	}, "i.id", f.Desc)
	q := `SELECT ` + invColsAliased + ` FROM investigations i` + w.sql() + order + `, i.id DESC LIMIT ? OFFSET ?`
	args := append(append([]interface{}{}, w.args...), clampLimit(f.Limit, 25, 200), f.Offset)
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*Investigation{}
	for rows.Next() {
		inv, err := scanInvestigation(rows, false)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, inv)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	for _, inv := range out {
		inv.Tags, _ = d.tagsFor(inv.ID)
	}
	return out, total, nil
}

// ListFindings returns stored findings across investigations.
func (d *DB) ListFindings(f Filter) ([]*FindingRow, int, error) {
	var w where
	if f.Severity != "" {
		w.add(`severity = ?`, f.Severity)
	}
	if f.Category != "" {
		w.add(`category = ?`, f.Category)
	}
	if f.Q != "" {
		w.add(`domain LIKE ? ESCAPE '\'`, likeEscape(strings.ToLower(f.Q)))
	}
	if f.Domain != "" {
		w.add(`domain = ?`, f.Domain)
	}
	if f.From != "" {
		w.add(`created_at >= ?`, f.From)
	}
	if f.To != "" {
		w.add(`created_at <= ?`, f.To)
	}
	var total int
	if err := d.QueryRow(`SELECT COUNT(*) FROM security_findings`+w.sql(), w.args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	order := orderBy(f.Sort, map[string]string{
		"created_at": "created_at", "domain": "domain", "category": "category",
		"severity": "CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'WARNING' THEN 1 WHEN 'INFO' THEN 2 ELSE 3 END",
	}, "id", f.Desc)
	args := append(append([]interface{}{}, w.args...), clampLimit(f.Limit, 25, 500), f.Offset)
	rows, err := d.Query(`SELECT id, investigation_id, domain, severity, category, description, evidence, remediation, created_at
		FROM security_findings`+w.sql()+order+`, id DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*FindingRow{}
	for rows.Next() {
		r, err := scanFinding(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// ---- scan history ----

type HistoryRow struct {
	ID        int    `json:"id"`
	Domain    string `json:"domain"`
	Type      string `json:"type"`
	Server    string `json:"server"`
	Rcode     string `json:"rcode"`
	LatencyMs int    `json:"latency_ms"`
	Source    string `json:"source"`
	Records   string `json:"records,omitempty"`
	ScannedAt string `json:"scanned_at"`
}

func (d *DB) SearchHistory(f Filter, withRecords bool) ([]HistoryRow, int, error) {
	var w where
	if f.Q != "" {
		w.add(`(domain LIKE ? ESCAPE '\' OR records LIKE ? ESCAPE '\')`, likeEscape(strings.ToLower(f.Q)), likeEscape(f.Q))
	}
	if f.Domain != "" {
		w.add(`domain = ?`, f.Domain)
	}
	if f.Type != "" {
		w.add(`query_type = ?`, f.Type)
	}
	if f.Rcode != "" {
		w.add(`rcode = ?`, f.Rcode)
	}
	if f.Server != "" {
		w.add(`server = ?`, f.Server)
	}
	if f.Source != "" {
		w.add(`source = ?`, f.Source)
	}
	if f.From != "" {
		w.add(`scanned_at >= ?`, f.From)
	}
	if f.To != "" {
		w.add(`scanned_at <= ?`, f.To)
	}
	var total int
	if err := d.QueryRow(`SELECT COUNT(*) FROM scan_history`+w.sql(), w.args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	order := orderBy(f.Sort, map[string]string{
		"scanned_at": "scanned_at", "domain": "domain", "type": "query_type", "rcode": "rcode",
		"latency": "latency_ms", "server": "server",
	}, "scanned_at", f.Desc)
	recCol := "''"
	if withRecords {
		recCol = "COALESCE(records,'')"
	}
	limit := clampLimit(f.Limit, 50, 500)
	if withRecords && f.Limit > 5000 {
		limit = 5000 // exports may request a larger window
	} else if withRecords && f.Limit > 500 {
		limit = f.Limit
	}
	args := append(append([]interface{}{}, w.args...), limit, f.Offset)
	rows, err := d.Query(`SELECT id, domain, query_type, server, rcode, latency_ms, source, `+recCol+`, scanned_at
		FROM scan_history`+w.sql()+order+`, id DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []HistoryRow{}
	for rows.Next() {
		var h HistoryRow
		var at sql.NullTime
		if err := rows.Scan(&h.ID, &h.Domain, &h.Type, &h.Server, &h.Rcode, &h.LatencyMs, &h.Source, &h.Records, &at); err != nil {
			return nil, 0, err
		}
		h.ScannedAt = iso(at)
		out = append(out, h)
	}
	return out, total, rows.Err()
}

// ---- changes & alerts ----

type ChangeRow struct {
	ID         int    `json:"id"`
	Domain     string `json:"domain"`
	Type       string `json:"type"`
	ChangeType string `json:"change_type"`
	Old        string `json:"old_records"`
	New        string `json:"new_records"`
	DetectedAt string `json:"detected_at"`
}

func (d *DB) ListChanges(f Filter) ([]ChangeRow, int, error) {
	var w where
	if f.Domain != "" {
		w.add(`domain = ?`, f.Domain)
	} else if f.Q != "" {
		w.add(`domain LIKE ? ESCAPE '\'`, likeEscape(strings.ToLower(f.Q)))
	}
	if f.Type != "" {
		w.add(`query_type = ?`, f.Type)
	}
	if f.From != "" {
		w.add(`detected_at >= ?`, f.From)
	}
	if f.To != "" {
		w.add(`detected_at <= ?`, f.To)
	}
	var total int
	if err := d.QueryRow(`SELECT COUNT(*) FROM change_history`+w.sql(), w.args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args := append(append([]interface{}{}, w.args...), clampLimit(f.Limit, 25, 500), f.Offset)
	rows, err := d.Query(`SELECT id, domain, query_type, change_type, COALESCE(old_records,''), COALESCE(new_records,''), detected_at
		FROM change_history`+w.sql()+` ORDER BY detected_at DESC, id DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []ChangeRow{}
	for rows.Next() {
		var c ChangeRow
		var at sql.NullTime
		if err := rows.Scan(&c.ID, &c.Domain, &c.Type, &c.ChangeType, &c.Old, &c.New, &at); err != nil {
			return nil, 0, err
		}
		c.DetectedAt = iso(at)
		out = append(out, c)
	}
	return out, total, rows.Err()
}

type AlertRow struct {
	ID           int    `json:"id"`
	Domain       string `json:"domain"`
	Message      string `json:"message"`
	Severity     string `json:"severity"`
	Acknowledged bool   `json:"acknowledged"`
	CreatedAt    string `json:"created_at"`
}

func (d *DB) ListAlerts(f Filter, onlyOpen bool) ([]AlertRow, int, error) {
	var w where
	if onlyOpen {
		w.add(`acknowledged = 0`)
	}
	if f.Severity != "" {
		w.add(`severity = ?`, f.Severity)
	}
	if f.Domain != "" {
		w.add(`domain = ?`, f.Domain)
	}
	if f.From != "" {
		w.add(`created_at >= ?`, f.From)
	}
	if f.To != "" {
		w.add(`created_at <= ?`, f.To)
	}
	var total int
	if err := d.QueryRow(`SELECT COUNT(*) FROM alerts`+w.sql(), w.args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args := append(append([]interface{}{}, w.args...), clampLimit(f.Limit, 20, 200), f.Offset)
	rows, err := d.Query(`SELECT id, domain, message, severity, acknowledged, created_at
		FROM alerts`+w.sql()+` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []AlertRow{}
	for rows.Next() {
		var a AlertRow
		var ack int
		var at sql.NullTime
		if err := rows.Scan(&a.ID, &a.Domain, &a.Message, &a.Severity, &ack, &at); err != nil {
			return nil, 0, err
		}
		a.Acknowledged = ack == 1
		a.CreatedAt = iso(at)
		out = append(out, a)
	}
	return out, total, rows.Err()
}

// AcknowledgeAlert marks one alert (id > 0) or every open alert (id == 0) as handled.
func (d *DB) AcknowledgeAlert(id int) (int64, error) {
	var res sql.Result
	var err error
	if id > 0 {
		res, err = d.Exec(`UPDATE alerts SET acknowledged = 1 WHERE id = ?`, id)
	} else {
		res, err = d.Exec(`UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0`)
	}
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if id > 0 && n == 0 {
		return 0, ErrNotFound
	}
	return n, nil
}

func daysAgo(n int) string { return time.Now().UTC().AddDate(0, 0, -n).Format(TSLayout) }
