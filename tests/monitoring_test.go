package tests

import (
	"os"
	"testing"
	"time"

	"dns-sentinel/internal/config"
	"dns-sentinel/internal/database"
	"dns-sentinel/internal/dns"
	"dns-sentinel/internal/monitoring"
)

func TestChangeDetection(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DatabasePath = "./data/test_monitor.db"

	// Ensure clean test DB
	os.Remove(cfg.DatabasePath)

	db, err := database.NewDB(cfg)
	if err != nil {
		t.Fatalf("Failed to init test DB: %v", err)
	}
	defer db.Close()
	defer os.Remove(cfg.DatabasePath)

	// Simulate first scan
	res1 := &dns.Result{
		Domain: "test.com", QueryType: "A", Server: "1.1.1.1",
		Latency: 10 * time.Millisecond, Rcode: "NOERROR",
		Records: []string{"test.com. 300 IN A 1.2.3.4"},
	}
	if err := monitoring.DetectAndRecordChanges(db.DB, res1); err != nil {
		t.Fatalf("First scan failed: %v", err)
	}

	// Simulate second scan with changed record
	res2 := &dns.Result{
		Domain: "test.com", QueryType: "A", Server: "1.1.1.1",
		Latency: 12 * time.Millisecond, Rcode: "NOERROR",
		Records: []string{"test.com. 300 IN A 1.2.3.4", "test.com. 300 IN A 5.6.7.8"},
	}
	if err := monitoring.DetectAndRecordChanges(db.DB, res2); err != nil {
		t.Fatalf("Second scan failed: %v", err)
	}

	// Verify change was recorded
	var changeType string
	err = db.QueryRow(`SELECT change_type FROM change_history WHERE domain = 'test.com'`).Scan(&changeType)
	if err != nil {
		t.Fatalf("Failed to find change history: %v", err)
	}
	if changeType != string(monitoring.ChangeAdded) {
		t.Errorf("Expected change type ADDED, got %s", changeType)
	}
}
