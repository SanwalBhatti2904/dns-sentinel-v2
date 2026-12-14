package notify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"dns-sentinel/internal/config"
	"dns-sentinel/internal/database"
)

func TestValidateURL(t *testing.T) {
	for _, ok := range []string{"http://localhost:9000/hook", "https://hooks.example.com/x"} {
		if err := ValidateURL(ok); err != nil {
			t.Errorf("%s rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "ftp://x", "javascript:alert(1)", "http://", "https://user:pw@example.com/", "not a url"} {
		if ValidateURL(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestNotifyHonoursSettingsAndSeverity(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DatabasePath = filepath.Join(t.TempDir(), "n.db")
	db, err := database.NewDB(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.CloseDB()

	got := make(chan Payload, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p Payload
		json.NewDecoder(r.Body).Decode(&p)
		got <- p
	}))
	defer srv.Close()

	n := New(db)
	n.Notify("a.test", "disabled", "CRITICAL")
	db.SetSetting(KeyURL, srv.URL)
	db.SetSetting(KeyEnabled, "1")
	db.SetSetting(KeyMinSeverity, "WARNING")
	n.Notify("a.test", "below minimum", "INFO")
	n.Notify("a.test", "removed record", "WARNING")

	select {
	case p := <-got:
		if p.Message != "removed record" || p.Severity != "WARNING" || p.Domain != "a.test" || p.Source != "dns-sentinel" {
			t.Fatalf("payload = %+v", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no webhook delivered")
	}
	select {
	case p := <-got:
		t.Fatalf("unexpected extra delivery: %+v", p)
	case <-time.After(200 * time.Millisecond):
	}
	if err := n.SendTest(srv.URL); err != nil {
		t.Fatal(err)
	}
	if err := n.SendTest("ftp://x"); err == nil {
		t.Error("invalid URL accepted by SendTest")
	}
}
