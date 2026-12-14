package database

import (
	"database/sql"
	"path/filepath"
	"testing"

	"dns-sentinel/internal/config"
	"dns-sentinel/internal/dns"
	_ "github.com/mattn/go-sqlite3"
)

func newTestDB(t *testing.T) *DB {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.DatabasePath = filepath.Join(t.TempDir(), "t.db")
	db, err := NewDB(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.CloseDB() })
	return db
}

// The exact schema 0.5.x created, with rows in it.
func TestMigrationFromLegacyDatabasePreservesData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	raw, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range migrations[0].stmts {
		if _, err := raw.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	raw.Exec(`INSERT INTO scan_history (domain, query_type, server, latency_ms, rcode, records) VALUES ('old.test','A','1.1.1.1',12,'NOERROR','old.test. 300 IN A 192.0.2.1')`)
	raw.Exec(`INSERT INTO monitoring_profiles (domain, query_type, server, interval_seconds) VALUES ('old.test','A','1.1.1.1',300)`)
	raw.Exec(`INSERT INTO alerts (domain, message, severity) VALUES ('old.test','DNS Record ADDED','INFO')`)
	raw.Exec(`INSERT INTO change_history (domain, query_type, change_type, old_records, new_records) VALUES ('old.test','A','ADDED','','x')`)
	raw.Close()

	cfg := config.DefaultConfig()
	cfg.DatabasePath = path
	db, err := NewDB(cfg)
	if err != nil {
		t.Fatalf("migration failed: %v", err)
	}
	defer db.CloseDB()

	if v := db.SchemaVersion(); v != LatestSchemaVersion() {
		t.Fatalf("schema version = %d", v)
	}
	var src, dom string
	if err := db.QueryRow(`SELECT domain, source FROM scan_history`).Scan(&dom, &src); err != nil || dom != "old.test" || src != "legacy" {
		t.Fatalf("scan_history row lost or wrong: %v %q %q", err, dom, src)
	}
	if n := db.count(`SELECT COUNT(*) FROM monitoring_profiles WHERE domain='old.test' AND is_active=1`); n != 1 {
		t.Fatal("monitoring profile lost")
	}
	if n := db.count(`SELECT COUNT(*) FROM alerts WHERE acknowledged = 0`); n != 1 {
		t.Fatal("alert lost or acknowledged default wrong")
	}
	if n := db.count(`SELECT COUNT(*) FROM change_history`); n != 1 {
		t.Fatal("change history lost")
	}
	// A pre-migration backup of the old database must exist.
	matches, _ := filepath.Glob(path + ".pre-v*.bak")
	if len(matches) != 1 {
		t.Fatalf("expected one pre-migration backup, found %v", matches)
	}
	bak, _ := sql.Open("sqlite3", matches[0])
	defer bak.Close()
	var n int
	if err := bak.QueryRow(`SELECT COUNT(*) FROM scan_history`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("backup unusable: %v %d", err, n)
	}
	var mode string
	db.QueryRow(`PRAGMA journal_mode`).Scan(&mode)
	if mode != "wal" {
		t.Errorf("journal mode = %s, want wal", mode)
	}
}

func TestMigrationIsIdempotent(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DatabasePath = filepath.Join(t.TempDir(), "a.db")
	db, err := NewDB(cfg)
	if err != nil {
		t.Fatal(err)
	}
	db.CloseDB()
	db, err = NewDB(cfg)
	if err != nil {
		t.Fatalf("second open failed: %v", err)
	}
	defer db.CloseDB()
	if n := db.count(`SELECT COUNT(*) FROM schema_migrations`); n != len(migrations) {
		t.Fatalf("migrations recorded %d times", n)
	}
	// A fresh database has nothing to back up.
	if m, _ := filepath.Glob(cfg.DatabasePath + ".pre-v*.bak"); len(m) != 0 {
		t.Errorf("unexpected backup for a fresh database: %v", m)
	}
}

func TestFailedMigrationRollsBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f.db")
	raw, _ := sql.Open("sqlite3", path)
	defer raw.Close()
	if _, err := raw.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at DATETIME DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	// Version 2 is "applied" but its table is missing: re-running v1 only. Instead break v2 by
	// pre-creating a conflicting table, then expect the whole v2 transaction to roll back.
	for _, s := range migrations[0].stmts {
		raw.Exec(s)
	}
	raw.Exec(`INSERT INTO schema_migrations (version, name) VALUES (1, 'baseline')`)
	raw.Exec(`CREATE TABLE investigations (x INTEGER)`) // collides with migration 2
	err := migrate(raw, path)
	if err == nil {
		t.Fatal("expected migration failure")
	}
	if n := countRows(t, raw, `SELECT COUNT(*) FROM pragma_table_info('scan_history') WHERE name='source'`); n != 0 {
		t.Error("partial migration was not rolled back (source column exists)")
	}
	if n := countRows(t, raw, `SELECT COUNT(*) FROM schema_migrations WHERE version = 2`); n != 0 {
		t.Error("failed migration was recorded")
	}
}

func countRows(t *testing.T, db *sql.DB, q string) int {
	var n int
	if err := db.QueryRow(q).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func sampleInvestigation(domain string, score int) *Investigation {
	sc, cov := score, 100
	return &Investigation{
		Domain: domain, Kind: "full", Resolver: "1.1.1.1:53", RecordTypes: []string{"A"},
		Records: []RecordSet{{Type: "A", Rcode: "NOERROR", Answers: []dns.Answer{{Name: domain + ".", Type: "A", TTL: 60, Value: "192.0.2.1"}}}},
		Findings: []FindingRow{
			{Severity: "CRITICAL", Category: "SPF", Description: "no spf", Remediation: "add spf"},
			{Severity: "INFO", Category: "CAA", Description: "caa ok"},
		},
		Score: &sc, Coverage: &cov, Grade: "C",
	}
}

func TestInvestigationRoundTripFiltersTagsAndCascade(t *testing.T) {
	db := newTestDB(t)
	id1, err := db.SaveInvestigation(sampleInvestigation("a.test", 70))
	if err != nil {
		t.Fatal(err)
	}
	id2, _ := db.SaveInvestigation(sampleInvestigation("b.test", 95))

	inv, err := db.GetInvestigation(id1)
	if err != nil || inv.Critical != 1 || inv.Info != 1 || len(inv.Findings) != 2 || len(inv.Records[0].Answers) != 1 {
		t.Fatalf("round trip failed: %+v %v", inv, err)
	}
	if inv.Findings[0].Severity != "CRITICAL" {
		t.Error("findings must be ordered by severity")
	}
	if inv.Risk == nil || *inv.Risk != 3.0 {
		t.Errorf("risk = %v", inv.Risk)
	}

	if err := db.SetTags(id1, []string{"Prod", "customer-a", "prod"}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetTags(id1, []string{"bad tag!"}); err == nil {
		t.Error("invalid tag accepted")
	}
	items, total, _ := db.ListInvestigations(Filter{Tag: "prod"})
	if total != 1 || items[0].ID != id1 || len(items[0].Tags) != 2 {
		t.Fatalf("tag filter: %d %+v", total, items)
	}
	if _, total, _ := db.ListInvestigations(Filter{Q: "b.te"}); total != 1 {
		t.Error("domain substring filter failed")
	}
	if _, total, _ := db.ListInvestigations(Filter{Q: "%"}); total != 0 {
		t.Error("LIKE wildcard was not escaped")
	}
	if _, total, _ := db.ListInvestigations(Filter{Severity: "CRITICAL"}); total != 2 {
		t.Error("severity filter failed")
	}
	if _, total, _ := db.ListInvestigations(Filter{From: "2999-01-01 00:00:00"}); total != 0 {
		t.Error("date filter failed")
	}
	items, _, _ = db.ListInvestigations(Filter{Sort: "score", Desc: false})
	if items[0].ID != id1 || items[1].ID != id2 {
		t.Error("sort by score failed")
	}
	// Injection attempt in sort key falls back to the default column.
	if _, _, err := db.ListInvestigations(Filter{Sort: "id; DROP TABLE investigations"}); err != nil {
		t.Errorf("sort whitelist: %v", err)
	}

	fs, total, err := db.ListFindings(Filter{Severity: "CRITICAL"})
	if err != nil || total != 2 || len(fs) != 2 {
		t.Fatalf("findings list: %d %v", total, err)
	}

	if err := db.DeleteInvestigation(id1); err != nil {
		t.Fatal(err)
	}
	if n := db.count(`SELECT COUNT(*) FROM security_findings WHERE investigation_id = ?`, id1); n != 0 {
		t.Error("findings not cascaded")
	}
	if n := db.count(`SELECT COUNT(*) FROM investigation_tags`); n != 0 {
		t.Error("tags not cascaded")
	}
	if err := db.DeleteInvestigation(id1); err != ErrNotFound {
		t.Error("second delete should be ErrNotFound")
	}
}

func TestStatsAndAnalytics(t *testing.T) {
	db := newTestDB(t)
	if s := db.Stats(); s.AvgRisk != nil || s.Investigations != 0 {
		t.Fatalf("empty db must have no average risk: %+v", s)
	}
	db.SaveInvestigation(sampleInvestigation("a.test", 70)) // risk 3.0
	db.SaveInvestigation(sampleInvestigation("a.test", 50)) // latest for a.test: risk 5.0
	db.SaveInvestigation(sampleInvestigation("b.test", 90)) // risk 1.0
	db.Exec(`INSERT INTO scan_history (domain, query_type, server, latency_ms, rcode, records, source, scanned_at) VALUES ('a.test','MX','x',1,'NOERROR','','api',?)`, NowTS())

	s := db.Stats()
	if s.AvgRisk == nil || *s.AvgRisk != 3.0 || s.AvgRiskDomains != 2 {
		t.Fatalf("avg risk should use the latest investigation per domain: %+v", s)
	}
	if s.Investigations != 3 || s.NewResults7d != 3 || s.MonthlyLookups != 1 {
		t.Fatalf("stats = %+v", s)
	}

	hr, _ := db.HighRiskDomains(5)
	if len(hr) != 2 || hr[0].Domain != "a.test" || hr[0].LatestRisk != 5.0 || hr[0].MaxRisk != 5.0 || hr[0].Investigations != 2 {
		t.Fatalf("high risk = %+v", hr)
	}
	trend, err := db.RiskTrend(7, 5)
	if err != nil || len(trend.Labels) != 7 || len(trend.Series) != 2 {
		t.Fatalf("trend = %+v %v", trend, err)
	}
	last := trend.Series[0].Points[6]
	if last == nil || *last != 4.0 { // a.test: average of 3.0 and 5.0 on the same day
		t.Fatalf("daily average wrong: %v", last)
	}
	if trend.Series[0].Points[0] != nil {
		t.Error("days without investigations must be null, not zero")
	}
	sev, _ := db.FindingsBySeverity()
	if sev[0].Label != "CRITICAL" || sev[0].Count != 2 { // latest per domain: a.test + b.test
		t.Fatalf("severity counts = %+v", sev)
	}
	act, _ := db.Activity(7)
	if act.Investigations[6] != 3 || act.Lookups[6] != 1 {
		t.Fatalf("activity = %+v", act)
	}
	dist, _ := db.RecordDistribution(30)
	if len(dist) != 1 || dist[0].Label != "MX" {
		t.Fatalf("distribution = %+v", dist)
	}
}

func TestSettingsAndHistorySearch(t *testing.T) {
	db := newTestDB(t)
	if db.GetSetting("k", "def") != "def" {
		t.Fatal("default not returned")
	}
	db.SetSetting("k", "1")
	db.SetSetting("k", "2")
	if db.GetSetting("k", "def") != "2" {
		t.Fatal("upsert failed")
	}
	for i, d := range []string{"a.test", "b.test", "a.test"} {
		db.Exec(`INSERT INTO scan_history (domain, query_type, server, latency_ms, rcode, records, source, scanned_at) VALUES (?,?,?,?,?,?,?,?)`,
			d, "A", "1.1.1.1:53", i, "NOERROR", "rec-"+d, "api", NowTS())
	}
	rows, total, err := db.SearchHistory(Filter{Domain: "a.test", Limit: 1}, false)
	if err != nil || total != 2 || len(rows) != 1 {
		t.Fatalf("history search: %d %v", total, err)
	}
	if rows[0].Records != "" {
		t.Error("records should be omitted unless requested")
	}
	if _, total, _ := db.SearchHistory(Filter{Q: "rec-b"}, true); total != 1 {
		t.Error("free text should match record content")
	}
}
