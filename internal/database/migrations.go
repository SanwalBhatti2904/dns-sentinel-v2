package database

import (
	"database/sql"
	"fmt"
	"os"
	"strings"
)

type migration struct {
	version int
	name    string
	stmts   []string
}

// migrations is the ordered, append-only schema history.
// Version 1 is the schema shipped with DNS Sentinel 0.5.x and is idempotent,
// so databases created by older releases adopt it without data changes.
var migrations = []migration{
	{
		version: 1,
		name:    "baseline schema (0.5.x)",
		stmts: []string{
			`CREATE TABLE IF NOT EXISTS domains (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				domain TEXT UNIQUE NOT NULL,
				created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
				updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
			)`,
			`CREATE TABLE IF NOT EXISTS scan_history (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				domain TEXT NOT NULL,
				query_type TEXT NOT NULL,
				server TEXT NOT NULL,
				latency_ms INTEGER NOT NULL,
				rcode TEXT NOT NULL,
				records TEXT,
				scanned_at DATETIME DEFAULT CURRENT_TIMESTAMP
			)`,
			`CREATE TABLE IF NOT EXISTS monitoring_profiles (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				domain TEXT NOT NULL,
				query_type TEXT NOT NULL DEFAULT 'A',
				server TEXT NOT NULL DEFAULT '1.1.1.1',
				interval_seconds INTEGER NOT NULL DEFAULT 300,
				is_active BOOLEAN NOT NULL DEFAULT 1,
				created_at DATETIME DEFAULT CURRENT_TIMESTAMP
			)`,
			`CREATE TABLE IF NOT EXISTS change_history (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				domain TEXT NOT NULL,
				query_type TEXT NOT NULL,
				change_type TEXT NOT NULL,
				old_records TEXT,
				new_records TEXT,
				detected_at DATETIME DEFAULT CURRENT_TIMESTAMP
			)`,
			`CREATE TABLE IF NOT EXISTS alerts (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				domain TEXT NOT NULL,
				message TEXT NOT NULL,
				severity TEXT NOT NULL,
				created_at DATETIME DEFAULT CURRENT_TIMESTAMP
			)`,
			`CREATE INDEX IF NOT EXISTS idx_scan_history_domain ON scan_history(domain)`,
			`CREATE INDEX IF NOT EXISTS idx_scan_history_scanned_at ON scan_history(scanned_at)`,
			`CREATE INDEX IF NOT EXISTS idx_monitoring_active ON monitoring_profiles(is_active)`,
			`CREATE INDEX IF NOT EXISTS idx_change_history_domain ON change_history(domain)`,
		},
	},
	{
		version: 2,
		name:    "dashboard: investigations, findings, settings, monitoring state",
		stmts: []string{
			// Existing rows predate source tracking.
			`ALTER TABLE scan_history ADD COLUMN source TEXT NOT NULL DEFAULT 'legacy'`,
			`ALTER TABLE monitoring_profiles ADD COLUMN last_checked_at DATETIME`,
			`ALTER TABLE monitoring_profiles ADD COLUMN last_status TEXT`,
			`ALTER TABLE monitoring_profiles ADD COLUMN last_error TEXT`,
			`ALTER TABLE monitoring_profiles ADD COLUMN last_latency_ms INTEGER`,
			`ALTER TABLE alerts ADD COLUMN acknowledged INTEGER NOT NULL DEFAULT 0`,

			`CREATE TABLE investigations (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				domain TEXT NOT NULL,
				kind TEXT NOT NULL,
				resolver TEXT NOT NULL,
				dkim_selector TEXT NOT NULL DEFAULT '',
				record_types TEXT NOT NULL DEFAULT '',
				records_json TEXT NOT NULL DEFAULT '[]',
				score INTEGER,
				coverage INTEGER,
				grade TEXT,
				critical_count INTEGER NOT NULL DEFAULT 0,
				warning_count INTEGER NOT NULL DEFAULT 0,
				info_count INTEGER NOT NULL DEFAULT 0,
				unknown_count INTEGER NOT NULL DEFAULT 0,
				notes TEXT NOT NULL DEFAULT '',
				created_at DATETIME DEFAULT CURRENT_TIMESTAMP
			)`,
			`CREATE TABLE investigation_tags (
				investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
				tag TEXT NOT NULL,
				PRIMARY KEY (investigation_id, tag)
			)`,
			`CREATE TABLE security_findings (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				investigation_id INTEGER NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
				domain TEXT NOT NULL,
				severity TEXT NOT NULL,
				category TEXT NOT NULL,
				description TEXT NOT NULL,
				evidence TEXT NOT NULL DEFAULT '',
				remediation TEXT NOT NULL DEFAULT '',
				created_at DATETIME DEFAULT CURRENT_TIMESTAMP
			)`,
			`CREATE TABLE settings (
				key TEXT PRIMARY KEY,
				value TEXT NOT NULL,
				updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
			)`,

			`CREATE INDEX idx_scan_history_domain_time ON scan_history(domain, scanned_at)`,
			`CREATE INDEX idx_scan_history_type ON scan_history(query_type)`,
			`CREATE INDEX idx_monitoring_domain ON monitoring_profiles(domain)`,
			`CREATE INDEX idx_alerts_created ON alerts(created_at)`,
			`CREATE INDEX idx_alerts_severity ON alerts(severity)`,
			`CREATE INDEX idx_change_history_detected ON change_history(detected_at)`,
			`CREATE INDEX idx_investigations_domain_time ON investigations(domain, created_at)`,
			`CREATE INDEX idx_investigations_created ON investigations(created_at)`,
			`CREATE INDEX idx_tags_tag ON investigation_tags(tag)`,
			`CREATE INDEX idx_findings_severity ON security_findings(severity)`,
			`CREATE INDEX idx_findings_domain ON security_findings(domain)`,
			`CREATE INDEX idx_findings_created ON security_findings(created_at)`,
			`CREATE INDEX idx_findings_investigation ON security_findings(investigation_id)`,
		},
	},
}

// LatestSchemaVersion is the version a fully migrated database reports.
func LatestSchemaVersion() int { return migrations[len(migrations)-1].version }

func migrate(db *sql.DB, path string) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		name TEXT NOT NULL,
		applied_at DATETIME DEFAULT CURRENT_TIMESTAMP
	)`); err != nil {
		return err
	}

	current := 0
	if err := db.QueryRow(`SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&current); err != nil {
		return err
	}
	if current >= LatestSchemaVersion() {
		return nil
	}

	// An existing database (old release, or older schema version) is about to
	// change: take a consistent copy first so a failed upgrade is recoverable.
	var existing int
	db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='scan_history'`).Scan(&existing)
	if existing > 0 && path != "" && path != ":memory:" {
		backup := fmt.Sprintf("%s.pre-v%d.bak", path, LatestSchemaVersion())
		if _, err := os.Stat(backup); os.IsNotExist(err) {
			if _, err := db.Exec(`VACUUM INTO ?`, backup); err != nil {
				return fmt.Errorf("could not create pre-migration backup: %w", err)
			}
			os.Chmod(backup, 0600)
		}
	}

	for _, m := range migrations {
		if m.version <= current {
			continue
		}
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		for _, stmt := range m.stmts {
			if _, err := tx.Exec(stmt); err != nil {
				tx.Rollback()
				return fmt.Errorf("migration %d (%s) failed on %q: %w", m.version, m.name, firstLine(stmt), err)
			}
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations (version, name) VALUES (?, ?)`, m.version, m.name); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("migration %d commit failed: %w", m.version, err)
		}
	}
	return nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

// SchemaVersion reports the applied schema version.
func (d *DB) SchemaVersion() int {
	v := 0
	d.QueryRow(`SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&v)
	return v
}
