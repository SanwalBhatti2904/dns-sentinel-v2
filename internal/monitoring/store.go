package monitoring

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"dns-sentinel/internal/database"
	"dns-sentinel/internal/dns"
)

var (
	ErrDuplicate = errors.New("a monitoring profile for this domain, record type and resolver already exists")
	ErrNotFound  = errors.New("monitoring profile not found")
)

const (
	MinIntervalSeconds = 30
	MaxIntervalSeconds = 7 * 24 * 3600
)

// IntervalPresets are the intervals offered in the dashboard.
var IntervalPresets = []int{60, 300, 900, 1800, 3600, 21600, 86400}

type Profile struct {
	ID              int
	Domain          string
	Type            string
	Server          string
	IntervalSeconds int
	Active          bool
	CreatedAt       time.Time
	LastCheckedAt   *time.Time
	LastStatus      string
	LastError       string
	LastLatencyMs   *int
}

// Validate normalises user input for a new profile.
func Validate(domain, qtype, server string, interval int) (d, t, s string, err error) {
	d, err = dns.ValidateDomain(domain)
	if err != nil {
		return
	}
	t = strings.ToUpper(strings.TrimSpace(qtype))
	if t == "" {
		t = "A"
	}
	if _, err = dns.TypeFromString(t); err != nil {
		return
	}
	if strings.TrimSpace(server) == "" {
		server = "1.1.1.1"
	}
	if s, err = dns.ValidateResolver(server); err != nil {
		return
	}
	if interval < MinIntervalSeconds || interval > MaxIntervalSeconds {
		err = fmt.Errorf("interval must be between %d and %d seconds", MinIntervalSeconds, MaxIntervalSeconds)
	}
	return
}

const profileCols = `id, domain, query_type, server, interval_seconds, is_active, created_at,
	last_checked_at, COALESCE(last_status,''), COALESCE(last_error,''), last_latency_ms`

func scanProfile(sc interface{ Scan(...interface{}) error }) (*Profile, error) {
	var p Profile
	var active bool // the driver maps BOOLEAN columns to bool
	var created, last sql.NullTime
	var lat sql.NullInt64
	if err := sc.Scan(&p.ID, &p.Domain, &p.Type, &p.Server, &p.IntervalSeconds, &active, &created,
		&last, &p.LastStatus, &p.LastError, &lat); err != nil {
		return nil, err
	}
	p.Active = active
	if created.Valid {
		p.CreatedAt = created.Time
	}
	if last.Valid {
		t := last.Time
		p.LastCheckedAt = &t
	}
	if lat.Valid {
		v := int(lat.Int64)
		p.LastLatencyMs = &v
	}
	return &p, nil
}

// Create validates and inserts a profile, rejecting duplicates.
func Create(db *database.DB, domain, qtype, server string, interval int) (*Profile, error) {
	d, t, s, err := Validate(domain, qtype, server, interval)
	if err != nil {
		return nil, err
	}
	tx, err := db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM monitoring_profiles WHERE lower(domain)=? AND query_type=? AND server=?`, d, t, s).Scan(&n); err != nil {
		return nil, err
	}
	if n > 0 {
		return nil, ErrDuplicate
	}
	res, err := tx.Exec(`INSERT INTO monitoring_profiles (domain, query_type, server, interval_seconds, created_at) VALUES (?, ?, ?, ?, ?)`,
		d, t, s, interval, database.NowTS())
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return Get(db, int(id))
}

func Get(db *database.DB, id int) (*Profile, error) {
	p, err := scanProfile(db.QueryRow(`SELECT `+profileCols+` FROM monitoring_profiles WHERE id = ?`, id))
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	return p, err
}

func List(db *database.DB) ([]*Profile, error) {
	rows, err := db.Query(`SELECT ` + profileCols + ` FROM monitoring_profiles ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Profile{}
	for rows.Next() {
		p, err := scanProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func SetActive(db *database.DB, id int, active bool) error {
	v := 0
	if active {
		v = 1
	}
	res, err := db.Exec(`UPDATE monitoring_profiles SET is_active = ? WHERE id = ?`, v, id)
	return affected(res, err)
}

func SetInterval(db *database.DB, id, interval int) error {
	if interval < MinIntervalSeconds || interval > MaxIntervalSeconds {
		return fmt.Errorf("interval must be between %d and %d seconds", MinIntervalSeconds, MaxIntervalSeconds)
	}
	res, err := db.Exec(`UPDATE monitoring_profiles SET interval_seconds = ? WHERE id = ?`, interval, id)
	return affected(res, err)
}

func Delete(db *database.DB, id int) error {
	res, err := db.Exec(`DELETE FROM monitoring_profiles WHERE id = ?`, id)
	return affected(res, err)
}

func affected(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func recordCheck(db *database.DB, id int, status, errMsg string, latencyMs int64) {
	db.Exec(`UPDATE monitoring_profiles SET last_checked_at = ?, last_status = ?, last_error = ?, last_latency_ms = ? WHERE id = ?`,
		database.NowTS(), status, errMsg, latencyMs, id)
}
