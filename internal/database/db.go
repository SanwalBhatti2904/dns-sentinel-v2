package database

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"dns-sentinel/internal/config"
	_ "github.com/mattn/go-sqlite3"
)

type DB struct {
	*sql.DB
	path string
}

// TSLayout is the canonical timestamp layout stored in every DATETIME column
// (identical to SQLite's CURRENT_TIMESTAMP output, always UTC).
const TSLayout = "2006-01-02 15:04:05"

// NowTS returns the current UTC time in the canonical storage layout.
func NowTS() string { return time.Now().UTC().Format(TSLayout) }

func NewDB(cfg *config.Config) (*DB, error) {
	dir := filepath.Dir(cfg.DatabasePath)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return nil, fmt.Errorf("failed to create database directory: %w", err)
	}

	dsn := cfg.DatabasePath + "?_busy_timeout=5000&_foreign_keys=on&_synchronous=NORMAL"
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}
	// Keep the footprint small on low-memory machines; SQLite serialises writers anyway.
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)

	if _, err := db.Exec("PRAGMA journal_mode=WAL;"); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to set WAL mode: %w", err)
	}

	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}

	if err := migrate(db, cfg.DatabasePath); err != nil {
		db.Close()
		return nil, fmt.Errorf("migration failed: %w", err)
	}

	return &DB{DB: db, path: cfg.DatabasePath}, nil
}

// Path returns the database file path (for operator tooling, never for API output).
func (d *DB) Path() string { return d.path }

func (d *DB) CloseDB() error {
	d.Exec("PRAGMA wal_checkpoint(TRUNCATE);")
	return d.Close()
}
