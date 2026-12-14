package config

import (
	"time"
)

type Config struct {
	DefaultServers []string
	Timeout        time.Duration
	Retries        int
	MaxConcurrency int
	DatabasePath   string
}

func DefaultConfig() *Config {
	return &Config{
		DefaultServers: []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"},
		Timeout:        3 * time.Second,
		Retries:        2,
		MaxConcurrency: 10, // Safe for 4GB RAM / i3-2100
		DatabasePath:   "./data/dns_sentinel.db",
	}
}
