package monitoring

import (
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"dns-sentinel/internal/config"
	"dns-sentinel/internal/database"
	"dns-sentinel/internal/dns"
	"dns-sentinel/internal/logger"
	"dns-sentinel/internal/testutil"
	"io"
)

func testDB(t *testing.T) (*database.DB, *config.Config) {
	t.Helper()
	logger.Init("error", io.Discard)
	cfg := config.DefaultConfig()
	cfg.DatabasePath = filepath.Join(t.TempDir(), "m.db")
	cfg.Timeout = time.Second
	cfg.Retries = 0
	db, err := database.NewDB(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.CloseDB() })
	return db, cfg
}

func TestProfileValidationAndDuplicates(t *testing.T) {
	db, _ := testDB(t)
	p, err := Create(db, "Example.COM.", "mx", "1.1.1.1", 300)
	if err != nil || p.Domain != "example.com" || p.Type != "MX" || p.Server != "1.1.1.1:53" || !p.Active {
		t.Fatalf("create: %+v %v", p, err)
	}
	if _, err := Create(db, "example.com", "MX", "1.1.1.1:53", 600); err != ErrDuplicate {
		t.Fatalf("duplicate not rejected: %v", err)
	}
	// Different type or resolver is a different profile.
	if _, err := Create(db, "example.com", "A", "1.1.1.1", 300); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(db, "example.com", "MX", "8.8.8.8", 300); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []struct {
		d, t, s string
		i       int
	}{{"", "A", "1.1.1.1", 300}, {"a b", "A", "1.1.1.1", 300}, {"x.com", "BOGUS", "1.1.1.1", 300}, {"x.com", "A", "bad host", 300}, {"x.com", "A", "1.1.1.1", 5}, {"x.com", "A", "1.1.1.1", 99999999}} {
		if _, err := Create(db, bad.d, bad.t, bad.s, bad.i); err == nil {
			t.Errorf("expected validation error for %+v", bad)
		}
	}
	if err := SetActive(db, p.ID, false); err != nil {
		t.Fatal(err)
	}
	if got, _ := Get(db, p.ID); got.Active {
		t.Error("pause did not persist")
	}
	if err := SetInterval(db, p.ID, 10); err == nil {
		t.Error("interval below minimum accepted")
	}
	if err := Delete(db, p.ID); err != nil {
		t.Fatal(err)
	}
	if err := Delete(db, p.ID); err != ErrNotFound {
		t.Error("second delete should be ErrNotFound")
	}
	if list, _ := List(db); len(list) != 2 {
		t.Errorf("list = %d", len(list))
	}
}

func res(rcode string, recs ...string) *dns.Result {
	return &dns.Result{Domain: "t.test", QueryType: "A", Server: "s:53", Rcode: rcode, Records: recs, Latency: time.Millisecond}
}

func changes(t *testing.T, db *database.DB) (n int, last string) {
	db.QueryRow(`SELECT COUNT(*) FROM change_history`).Scan(&n)
	db.QueryRow(`SELECT COALESCE(MAX(change_type),'') FROM change_history`).Scan(&last)
	return
}

func TestChangeDetectionRules(t *testing.T) {
	db, _ := testDB(t)
	var hooked int32
	hook := func(domain, msg, sev string) { atomic.AddInt32(&hooked, 1) }
	do := func(r *dns.Result) {
		if err := DetectAndRecordChangesFor(db.DB, r, "monitor", hook); err != nil {
			t.Fatal(err)
		}
	}

	do(res("NOERROR", "t.test.\t300\tIN\tA\t192.0.2.1"))
	if n, _ := changes(t, db); n != 0 {
		t.Fatal("first scan must not create a change")
	}
	// A caching resolver returns a lower TTL: not a change.
	do(res("NOERROR", "t.test.\t287\tIN\tA\t192.0.2.1"))
	if n, _ := changes(t, db); n != 0 {
		t.Fatal("TTL countdown was reported as a change")
	}
	// SERVFAIL empties the answer; it says nothing about the zone.
	do(res("SERVFAIL"))
	do(res("NOERROR", "t.test.\t300\tIN\tA\t192.0.2.1"))
	if n, _ := changes(t, db); n != 0 {
		t.Fatal("SERVFAIL produced a spurious change")
	}
	do(res("NOERROR", "t.test.\t300\tIN\tA\t192.0.2.1", "t.test.\t300\tIN\tA\t192.0.2.2"))
	if _, last := changes(t, db); last != "ADDED" {
		t.Fatalf("expected ADDED, got %q", last)
	}
	do(res("NOERROR", "t.test.\t300\tIN\tA\t192.0.2.2"))
	var sev string
	db.QueryRow(`SELECT severity FROM alerts ORDER BY id DESC LIMIT 1`).Scan(&sev)
	if _, last := changes(t, db); last == "" || sev != "WARNING" {
		t.Fatalf("removal should raise a WARNING alert, got %q", sev)
	}
	do(res("NOERROR", "t.test.\t300\tIN\tA\t192.0.2.9"))
	var ct string
	db.QueryRow(`SELECT change_type FROM change_history ORDER BY id DESC LIMIT 1`).Scan(&ct)
	if ct != "MODIFIED" {
		t.Fatalf("expected MODIFIED, got %s", ct)
	}
	if atomic.LoadInt32(&hooked) != 3 {
		t.Fatalf("alert hook called %d times, want 3", hooked)
	}
	// Records appearing from an empty (NXDOMAIN) previous scan are a change.
	do(res("NXDOMAIN"))
	do(res("NOERROR", "t.test.\t300\tIN\tA\t192.0.2.1"))
	db.QueryRow(`SELECT change_type FROM change_history ORDER BY id DESC LIMIT 1`).Scan(&ct)
	if ct != "ADDED" {
		t.Fatalf("records appearing after NXDOMAIN should be ADDED, got %s", ct)
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestManagerSchedulesChecksAndDetectsChanges(t *testing.T) {
	db, cfg := testDB(t)
	fx := testutil.StartDNS(t, `m.test. 300 IN A 192.0.2.1`)
	active, _ := Create(db, "m.test", "A", fx.Addr, 60)
	paused, _ := Create(db, "m.test", "A", "127.0.0.1:9", 60)
	SetActive(db, paused.ID, false)

	m := NewManager(db, cfg, 2)
	m.SetTick(50 * time.Millisecond)
	var alerts int32
	m.SetAlertHook(func(string, string, string) { atomic.AddInt32(&alerts, 1) })
	m.Start()
	waitFor(t, "first check", func() bool { p, _ := Get(db, active.ID); return p.LastCheckedAt != nil })

	p, _ := Get(db, active.ID)
	if p.LastStatus != "NOERROR" || p.LastError != "" || p.LastLatencyMs == nil {
		t.Fatalf("check state not recorded: %+v", p)
	}
	// Interval is 60 s, so the scheduler must not re-run the profile on later ticks.
	time.Sleep(300 * time.Millisecond)
	if n := fx.QueryCount(); n != 1 {
		t.Fatalf("profile checked %d times within its interval", n)
	}
	if pp, _ := Get(db, paused.ID); pp.LastCheckedAt != nil {
		t.Error("paused profile was checked")
	}

	fx.Set(`m.test. 300 IN A 192.0.2.1`, `m.test. 300 IN A 192.0.2.7`)
	if _, err := m.CheckNow(active.ID); err != nil {
		t.Fatal(err)
	}
	if n, last := changes(t, db); n != 1 || last != "ADDED" {
		t.Fatalf("change not detected: %d %s", n, last)
	}
	if atomic.LoadInt32(&alerts) != 1 {
		t.Errorf("alert hook count = %d", alerts)
	}
	if _, err := m.CheckNow(99999); err != ErrNotFound {
		t.Errorf("unknown id: %v", err)
	}

	done := make(chan struct{})
	go func() { m.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Stop() hung")
	}
	if m.Running() {
		t.Error("still running after Stop")
	}
}

func TestManagerRecordsResolverFailure(t *testing.T) {
	db, cfg := testDB(t)
	cfg.Timeout = 200 * time.Millisecond
	p, _ := Create(db, "m.test", "A", "127.0.0.1:1", 60)
	m := NewManager(db, cfg, 1)
	got, err := m.CheckNow(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastStatus != "ERROR" || got.LastError == "" {
		t.Fatalf("failure not recorded: %+v", got)
	}
	if n, _ := changes(t, db); n != 0 {
		t.Error("a failed lookup must not produce a change")
	}
}

func TestStopBeforeStartIsSafe(t *testing.T) {
	db, cfg := testDB(t)
	m := NewManager(db, cfg, 1)
	m.Stop() // never started: must not panic or block
	m.Start()
	m.Start() // idempotent
	m.Stop()
	m.Stop()
}

func TestSignatureChangesAreNotZoneChanges(t *testing.T) {
	db, _ := testDB(t)
	do := func(qtype string, recs ...string) {
		r := res("NOERROR", recs...)
		r.QueryType = qtype
		if err := DetectAndRecordChangesFor(db.DB, r, "monitor", nil); err != nil {
			t.Fatal(err)
		}
	}
	a := "t.test.\t300\tIN\tA\t192.0.2.1"
	do("A", a, "t.test.\t300\tIN\tRRSIG\tA 13 2 300 20261214000000 20261201000000 1 t.test. AAAA")
	// Same data, new signature and expiry (Cloudflare-style on-the-fly signing): no change.
	do("A", a, "t.test.\t299\tIN\tRRSIG\tA 13 2 300 20261216000000 20261203000000 1 t.test. BBBB")
	do("A", "t.test.\t300\tIN\tRRSIG\tA 13 2 300 20261218000000 20261205000000 1 t.test. CCCC", a)
	if n, _ := changes(t, db); n != 0 {
		t.Fatalf("RRSIG churn produced %d change(s)", n)
	}
	// A real data change still alerts.
	do("A", "t.test.\t300\tIN\tA\t192.0.2.9", "t.test.\t300\tIN\tRRSIG\tA 13 2 300 20261220000000 20261207000000 1 t.test. DDDD")
	if _, last := changes(t, db); last != "MODIFIED" {
		t.Fatalf("data change not detected: %q", last)
	}
	// Querying RRSIG itself treats signatures as data.
	do("RRSIG", "t.test.\t300\tIN\tRRSIG\tA 13 2 300 20261214000000 20261201000000 1 t.test. AAAA")
	do("RRSIG", "t.test.\t300\tIN\tRRSIG\tA 13 2 300 20261216000000 20261203000000 1 t.test. BBBB")
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM change_history WHERE query_type = 'RRSIG'`).Scan(&n)
	if n != 1 {
		t.Fatalf("explicit RRSIG queries must still detect changes, got %d", n)
	}
}
