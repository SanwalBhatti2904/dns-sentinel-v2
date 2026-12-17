package config

import (
	"path/filepath"
	"testing"
)

func TestDatabasePathDefaultAndOverride(t *testing.T) {
	t.Setenv(DataDirEnv, "")
	if got := DefaultConfig().DatabasePath; got != "./data/dns_sentinel.db" {
		t.Fatalf("default path = %q", got)
	}
	dir := t.TempDir()
	t.Setenv(DataDirEnv, dir)
	if got, want := DefaultConfig().DatabasePath, filepath.Join(dir, "dns_sentinel.db"); got != want {
		t.Fatalf("override path = %q, want %q", got, want)
	}
}
