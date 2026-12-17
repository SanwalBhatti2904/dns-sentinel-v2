package config

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Config struct {
	DefaultServers []string
	Timeout        time.Duration
	Retries        int
	MaxConcurrency int
	DatabasePath   string
}

// DataDirEnv overrides where the database and PCAP results are kept. It is
// used on Windows when the project folder is synced by OneDrive, which does
// not cope with SQLite's rapidly changing -wal/-shm files.
const DataDirEnv = "DNS_SENTINEL_DATA_DIR"

func DefaultConfig() *Config {
	db := "./data/dns_sentinel.db"
	if dir := strings.TrimSpace(os.Getenv(DataDirEnv)); dir != "" {
		db = filepath.Join(dir, "dns_sentinel.db")
	}
	return &Config{
		DefaultServers: []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"},
		Timeout:        3 * time.Second,
		Retries:        2,
		MaxConcurrency: 10, // Safe for 4GB RAM / i3-2100
		DatabasePath:   db,
	}
}
