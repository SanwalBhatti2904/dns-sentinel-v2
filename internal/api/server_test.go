package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"dns-sentinel/internal/config"
	"dns-sentinel/internal/database"
	"dns-sentinel/internal/logger"
)

func setupTestDB(t *testing.T) *database.DB {
	cfg := config.DefaultConfig()
	cfg.DatabasePath = "./test_api.db"

	// Clean up any existing test db
	os.Remove(cfg.DatabasePath)

	db, err := database.NewDB(cfg)
	if err != nil {
		t.Fatalf("Failed to create test database: %v", err)
	}
	return db
}

func TestHandleStats(t *testing.T) {
	logger.Init("error", os.Stdout) // Suppress logs during test
	db := setupTestDB(t)

	// Use cfg.DatabasePath for cleanup, not db.DatabasePath
	cfg := config.DefaultConfig()
	cfg.DatabasePath = "./test_api.db"
	defer db.CloseDB()
	defer os.Remove(cfg.DatabasePath)

	server := NewServer(db, "8080")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/stats", nil)
	rr := httptest.NewRecorder()

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/stats", server.handleStats)

	handler := loggingMiddleware(requestIDMiddleware(mux))
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusOK {
		t.Errorf("Handler returned wrong status code: got %v want %v", status, http.StatusOK)
	}

	var stats map[string]interface{}
	if err := json.Unmarshal(rr.Body.Bytes(), &stats); err != nil {
		t.Fatalf("Failed to unmarshal response: %v", err)
	}

	if stats["total_scans"].(float64) != 0 {
		t.Errorf("Expected 0 total scans, got %v", stats["total_scans"])
	}
}

func TestHandleHistory(t *testing.T) {
	logger.Init("error", os.Stdout)
	db := setupTestDB(t)

	cfg := config.DefaultConfig()
	cfg.DatabasePath = "./test_api.db"
	defer db.CloseDB()
	defer os.Remove(cfg.DatabasePath)

	server := NewServer(db, "8080")

	// Insert a test record
	_, err := db.Exec(`INSERT INTO scan_history (domain, query_type, server, latency_ms, rcode, records) VALUES (?, ?, ?, ?, ?, ?)`,
		"test.com", "A", "1.1.1.1", 50, "NOERROR", "test.com. 300 IN A 1.2.3.4")
	if err != nil {
		t.Fatalf("Failed to insert test record: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/history?limit=5", nil)
	rr := httptest.NewRecorder()

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/history", server.handleHistory)
	handler := loggingMiddleware(requestIDMiddleware(mux))

	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusOK {
		t.Errorf("Handler returned wrong status code: got %v want %v", status, http.StatusOK)
	}

	var history []map[string]interface{}
	if err := json.Unmarshal(rr.Body.Bytes(), &history); err != nil {
		t.Fatalf("Failed to unmarshal response: %v", err)
	}

	if len(history) != 1 {
		t.Errorf("Expected 1 history record, got %d", len(history))
	}
	if history[0]["domain"] != "test.com" {
		t.Errorf("Expected domain 'test.com', got %v", history[0]["domain"])
	}
}
