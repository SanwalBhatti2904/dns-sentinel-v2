package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dns-sentinel/internal/config"
	"dns-sentinel/internal/database"
	"dns-sentinel/internal/logger"
	"dns-sentinel/internal/pcap"
	"dns-sentinel/internal/testutil"
	"github.com/miekg/dns"
)

func workerBin() string { return filepath.Join("..", "..", pcap.DefaultWorkerPath()) }

type env struct {
	t    *testing.T
	srv  *Server
	http *httptest.Server
	db   *database.DB
	dns  *testutil.DNSFixture
}

func newEnv(t *testing.T, zone ...string) *env {
	t.Helper()
	logger.Init("error", io.Discard)
	cfg := config.DefaultConfig()
	cfg.DatabasePath = filepath.Join(t.TempDir(), "e2e.db")
	db, err := database.NewDB(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.CloseDB() })
	t.Setenv("DNS_SENTINEL_WEB_DIR", "../../web")
	t.Setenv("DNS_SENTINEL_PCAP_WORKER", workerBin())
	srv := NewServer(db, "0")
	srv.SetVersion("test")
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	e := &env{t: t, srv: srv, http: ts, db: db}
	if len(zone) > 0 {
		e.dns = testutil.StartDNS(t, zone...)
	}
	return e
}

func (e *env) do(method, path string, body interface{}) (*http.Response, []byte) {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.http.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func (e *env) json(method, path string, body interface{}, wantStatus int, out interface{}) {
	e.t.Helper()
	resp, b := e.do(method, path, body)
	if resp.StatusCode != wantStatus {
		e.t.Fatalf("%s %s: status %d, want %d: %s", method, path, resp.StatusCode, wantStatus, b)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			e.t.Fatalf("%s %s: bad JSON %v: %s", method, path, err, b)
		}
	}
}

func (e *env) errorMsg(method, path string, body interface{}, wantStatus int) string {
	e.t.Helper()
	var out map[string]string
	e.json(method, path, body, wantStatus, &out)
	if out["error"] == "" {
		e.t.Fatalf("%s %s: no error message", method, path)
	}
	return out["error"]
}

const fullZone = `healthy.test. 300 IN A 192.0.2.10`

func TestHealthConfigAndLegacyShapes(t *testing.T) {
	e := newEnv(t)
	var h map[string]interface{}
	e.json("GET", "/api/v1/health", nil, 200, &h)
	if h["status"] != "ok" || h["version"] != "test" || h["pcap_worker"] != true {
		t.Fatalf("health = %v", h)
	}
	var cfg map[string]interface{}
	e.json("GET", "/api/v1/config", nil, 200, &cfg)
	if len(cfg["record_types"].([]interface{})) != 15 {
		t.Errorf("record types = %v", cfg["record_types"])
	}
	var stats map[string]interface{}
	e.json("GET", "/api/v1/stats", nil, 200, &stats)
	for _, k := range []string{"total_domains", "total_scans", "active_monitors", "total_alerts", "monitored_domains", "investigations", "avg_risk", "monthly_lookups", "active_alerts"} {
		if _, ok := stats[k]; !ok {
			t.Errorf("stats missing %q", k)
		}
	}
	if stats["avg_risk"] != nil {
		t.Error("avg_risk must be null when there is no data")
	}
	// Legacy list endpoints return bare arrays.
	var arr []interface{}
	for _, p := range []string{"/api/v1/history", "/api/v1/monitors", "/api/v1/alerts"} {
		e.json("GET", p, nil, 200, &arr)
	}
	e.errorMsg("GET", "/api/v1/nope", nil, 404)
	e.errorMsg("DELETE", "/api/v1/stats", nil, 405)
}

func TestLookupValidationAndResults(t *testing.T) {
	e := newEnv(t, `a.test. 300 IN A 192.0.2.1`, `a.test. 300 IN MX 10 mail.a.test.`)
	e.errorMsg("POST", "/api/v1/lookup", map[string]interface{}{"domain": "", "types": []string{"A"}}, 400)
	e.errorMsg("POST", "/api/v1/lookup", map[string]interface{}{"domain": "bad domain!", "types": []string{"A"}}, 400)
	e.errorMsg("POST", "/api/v1/lookup", map[string]interface{}{"domain": "a.test", "types": []string{"BOGUS"}}, 400)
	e.errorMsg("POST", "/api/v1/lookup", map[string]interface{}{"domain": "a.test", "types": []string{}}, 400)
	e.errorMsg("POST", "/api/v1/lookup", map[string]interface{}{"domain": "a.test", "types": []string{"A"}, "resolver": "not a resolver"}, 400)
	if msg := e.errorMsg("GET", "/api/v1/lookup", nil, 405); msg == "" {
		t.Fatal()
	}
	resp, _ := e.do("POST", "/api/v1/lookup", nil)
	if resp.StatusCode != 400 {
		t.Errorf("empty body status = %d", resp.StatusCode)
	}

	var out struct {
		Results []database.RecordSet `json:"results"`
		InvID   *int                 `json:"investigation_id"`
	}
	e.json("POST", "/api/v1/lookup", map[string]interface{}{"domain": "A.test.", "types": []string{"a", "MX", "AAAA"}, "resolver": e.dns.Addr}, 200, &out)
	if len(out.Results) != 3 || out.InvID != nil {
		t.Fatalf("results = %+v", out)
	}
	if out.Results[0].Answers[0].Value != "192.0.2.1" || out.Results[1].Answers[0].Value != "10 mail.a.test." || len(out.Results[2].Answers) != 0 {
		t.Fatalf("records = %+v", out.Results)
	}
	// The lookups were logged to history.
	var hist []database.HistoryRow
	e.json("GET", "/api/v1/history?domain=a.test", nil, 200, &hist)
	if len(hist) != 3 || hist[0].Source != "api" {
		t.Fatalf("history = %+v", hist)
	}

	e.json("POST", "/api/v1/lookup", map[string]interface{}{"domain": "a.test", "types": []string{"A"}, "resolver": e.dns.Addr, "save": true}, 200, &out)
	if out.InvID == nil {
		t.Fatal("save=true must return an investigation id")
	}

	// Unreachable resolver: the failure is reported per record type, not as a server error.
	e.srv.cfg.Timeout = 200_000_000
	e.srv.cfg.Retries = 0
	e.json("POST", "/api/v1/lookup", map[string]interface{}{"domain": "a.test", "types": []string{"A"}, "resolver": "127.0.0.1:1"}, 200, &out)
	if out.Results[0].Error == "" {
		t.Error("expected per-type error for unreachable resolver")
	}

	// PTR accepts an IP address.
	e2 := newEnv(t, `5.2.0.192.in-addr.arpa. 300 IN PTR host.a.test.`)
	e2.json("POST", "/api/v1/lookup", map[string]interface{}{"domain": "192.0.2.5", "types": []string{"PTR"}, "resolver": e2.dns.Addr}, 200, &out)
	if len(out.Results[0].Answers) != 1 {
		t.Fatalf("PTR = %+v", out.Results)
	}
}

func TestInvestigationLifecycleAndExports(t *testing.T) {
	e := newEnv(t,
		`inv.test. 300 IN A 192.0.2.1`,
		`inv.test. 300 IN TXT "v=spf1 -all"`,
		`inv.test. 300 IN TXT "<script>alert(1)</script>"`,
		`inv.test. 300 IN TXT "=HYPERLINK(\"http://evil\")"`,
	)
	var inv database.Investigation
	e.json("POST", "/api/v1/investigations", map[string]interface{}{"domain": "inv.test", "types": []string{"A", "TXT"}, "resolver": e.dns.Addr}, 201, &inv)
	if inv.ID == 0 || inv.Kind != "full" || len(inv.Records) != 2 || len(inv.Findings) == 0 || inv.Score == nil {
		t.Fatalf("investigation = %+v", inv)
	}
	if inv.Critical < 1 { // no DMARC
		t.Errorf("expected a critical finding (missing DMARC): %+v", inv.Findings)
	}

	var list listResponse
	e.json("GET", "/api/v1/investigations?q=inv.te&severity=CRITICAL&limit=5", nil, 200, &list)
	if list.Total != 1 {
		t.Fatalf("list = %+v", list)
	}
	e.errorMsg("GET", "/api/v1/investigations?severity=BOGUS", nil, 400)
	e.errorMsg("GET", "/api/v1/investigations?from=2026-13-45", nil, 400)
	e.errorMsg("GET", "/api/v1/investigations?from=2026-02-01&to=2026-01-01", nil, 400)
	e.json("GET", "/api/v1/investigations?from=2999-01-01", nil, 200, &list)
	if list.Total != 0 {
		t.Error("date-range filter ignored")
	}

	var patched database.Investigation
	e.json("PATCH", fmt.Sprintf("/api/v1/investigations/%d", inv.ID), map[string]interface{}{"tags": []string{"Client-A", "urgent"}, "notes": "checked <b>twice</b>"}, 200, &patched)
	if strings.Join(patched.Tags, ",") != "client-a,urgent" || patched.Notes != "checked <b>twice</b>" {
		t.Fatalf("patched = %+v", patched)
	}
	e.errorMsg("PATCH", fmt.Sprintf("/api/v1/investigations/%d", inv.ID), map[string]interface{}{"tags": []string{"<script>"}}, 400)
	e.json("GET", "/api/v1/investigations?tag=urgent", nil, 200, &list)
	if list.Total != 1 {
		t.Error("tag filter failed")
	}

	// Exports contain the real stored data.
	_, b := e.do("GET", fmt.Sprintf("/api/v1/investigations/%d/export?format=json", inv.ID), nil)
	var rep map[string]interface{}
	if err := json.Unmarshal(b, &rep); err != nil || rep["summary"] == "" || rep["investigation"] == nil {
		t.Fatalf("json report: %v %s", err, b)
	}
	resp, b := e.do("GET", fmt.Sprintf("/api/v1/investigations/%d/export?format=csv", inv.ID), nil)
	if !strings.Contains(resp.Header.Get("Content-Disposition"), "attachment") || !strings.Contains(string(b), "192.0.2.1") || !strings.Contains(string(b), "finding") {
		t.Fatalf("csv report: %s", b)
	}
	if strings.Contains(string(b), ",=HYPERLINK") || strings.Contains(string(b), "\"=HYPERLINK") {
		t.Error("CSV formula injection not neutralised")
	}
	resp, b = e.do("GET", fmt.Sprintf("/api/v1/investigations/%d/export?format=html&inline=1", inv.ID), nil)
	html := string(b)
	if resp.Header.Get("Content-Disposition") != "" || !strings.Contains(html, "inv.test") || !strings.Contains(html, "Recommendations") {
		t.Fatalf("html report incomplete")
	}
	if strings.Contains(html, "<script>alert(1)</script>") || !strings.Contains(html, "&lt;script&gt;") {
		t.Error("HTML report does not escape untrusted record content")
	}
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Error("report CSP missing")
	}
	e.errorMsg("GET", fmt.Sprintf("/api/v1/investigations/%d/export?format=pdf", inv.ID), nil, 400)
	e.errorMsg("GET", "/api/v1/investigations/9999/export", nil, 404)
	e.errorMsg("GET", "/api/v1/investigations/abc", nil, 400)

	e.json("DELETE", fmt.Sprintf("/api/v1/investigations/%d", inv.ID), nil, 200, nil)
	e.errorMsg("GET", fmt.Sprintf("/api/v1/investigations/%d", inv.ID), nil, 404)
}

func TestSecurityAnalyzeAndFindingsEndpoints(t *testing.T) {
	e := newEnv(t, `sec.test. 300 IN A 192.0.2.1`)
	e.errorMsg("POST", "/api/v1/security/analyze", map[string]interface{}{"domain": "sec.test", "dkim_selector": "bad selector!"}, 400)
	var inv database.Investigation
	e.json("POST", "/api/v1/security/analyze", map[string]interface{}{"domain": "sec.test", "dkim_selector": "k1", "resolver": e.dns.Addr}, 200, &inv)
	if inv.Kind != "security" || inv.Score == nil || *inv.Score != 46-20 { // SPF, DMARC, DKIM(selector missing) critical; CAA, DNSSEC warning
		t.Fatalf("score = %v, findings = %+v", inv.Score, inv.Findings)
	}
	var f listResponse
	e.json("GET", "/api/v1/findings?severity=CRITICAL&category=DKIM&domain=sec.test", nil, 200, &f)
	if f.Total != 1 {
		t.Fatalf("findings = %+v", f)
	}
	resp, b := e.do("GET", "/api/v1/findings/export?format=csv&severity=WARNING", nil)
	if resp.StatusCode != 200 || !strings.Contains(string(b), "CAA") || strings.Contains(string(b), ",CRITICAL,") {
		t.Fatalf("findings export: %s", b)
	}
	var tl []timelineItem
	e.json("GET", "/api/v1/timeline?domain=sec.test", nil, 200, &tl)
	if len(tl) != 1 || tl[0].Kind != "investigation" {
		t.Fatalf("timeline = %+v", tl)
	}
	e.errorMsg("GET", "/api/v1/timeline", nil, 400)

	var sc map[string]interface{}
	e.json("GET", "/api/v1/scoring", nil, 200, &sc)
	if sc["start"].(float64) != 100 {
		t.Error("scoring methodology missing")
	}
	// Analytics endpoints reflect the stored data.
	var risk struct {
		Series []struct{ Domain string } `json:"series"`
	}
	e.json("GET", "/api/v1/analytics/risk-trend?days=7", nil, 200, &risk)
	if len(risk.Series) != 1 || risk.Series[0].Domain != "sec.test" {
		t.Fatalf("risk trend = %+v", risk)
	}
	var sev []database.LabelCount
	e.json("GET", "/api/v1/analytics/findings-severity", nil, 200, &sev)
	if sev[0].Label != "CRITICAL" || sev[0].Count != 3 {
		t.Fatalf("severity = %+v", sev)
	}
	e.errorMsg("GET", "/api/v1/analytics/bogus", nil, 404)
}

func TestPropagationAndCompare(t *testing.T) {
	e := newEnv(t, `p.test. 300 IN A 192.0.2.1`)
	other := testutil.StartDNS(t, `p.test. 300 IN A 192.0.2.2`)
	var rep struct {
		Consistent bool       `json:"consistent"`
		Groups     [][]string `json:"groups"`
		Answered   int        `json:"answered"`
	}
	e.json("POST", "/api/v1/propagation", map[string]interface{}{"domain": "p.test", "type": "A", "resolvers": []string{e.dns.Addr, other.Addr}}, 200, &rep)
	if rep.Consistent || len(rep.Groups) != 2 || rep.Answered != 2 {
		t.Fatalf("propagation = %+v", rep)
	}
	e.errorMsg("POST", "/api/v1/propagation", map[string]interface{}{"domain": "p.test", "resolvers": []string{e.dns.Addr}}, 400)
	e.errorMsg("POST", "/api/v1/propagation", map[string]interface{}{"domain": "p.test", "resolvers": []string{e.dns.Addr, "bad host"}}, 400)

	var a, b database.Investigation
	e.json("POST", "/api/v1/investigations", map[string]interface{}{"domain": "p.test", "types": []string{"A"}, "include_security": false, "resolver": e.dns.Addr}, 201, &a)
	e.dns.Set(`p.test. 300 IN A 192.0.2.1`, `p.test. 300 IN A 192.0.2.3`)
	e.json("POST", "/api/v1/investigations", map[string]interface{}{"domain": "p.test", "types": []string{"A"}, "include_security": false, "resolver": e.dns.Addr}, 201, &b)
	var cmp struct {
		Records []recordDiff `json:"records"`
	}
	e.json("GET", fmt.Sprintf("/api/v1/investigations/compare?a=%d&b=%d", a.ID, b.ID), nil, 200, &cmp)
	if len(cmp.Records) != 1 || len(cmp.Records[0].Added) != 1 || !strings.Contains(cmp.Records[0].Added[0], "192.0.2.3") || cmp.Records[0].Unchanged != 1 {
		t.Fatalf("compare = %+v", cmp)
	}
	e.errorMsg("GET", "/api/v1/investigations/compare?a=1", nil, 400)
	e.errorMsg("GET", "/api/v1/investigations/compare?a=1&b=999", nil, 404)
}

func TestMonitoringAndAlerts(t *testing.T) {
	e := newEnv(t, `mon.test. 300 IN A 192.0.2.1`)
	body := map[string]interface{}{"domain": "mon.test", "type": "A", "server": e.dns.Addr, "interval_seconds": 300}
	var p map[string]interface{}
	e.json("POST", "/api/v1/monitors", body, 201, &p)
	id := int(p["id"].(float64))
	if p["is_active"] != true || p["last_checked_at"] != nil {
		t.Fatalf("profile = %v", p)
	}
	e.errorMsg("POST", "/api/v1/monitors", body, 409)
	e.errorMsg("POST", "/api/v1/monitors", map[string]interface{}{"domain": "mon.test", "type": "A", "server": "9.9.9.9", "interval_seconds": 5}, 400)
	e.errorMsg("POST", "/api/v1/monitors", map[string]interface{}{"domain": "", "type": "A"}, 400)

	path := fmt.Sprintf("/api/v1/monitors/%d", id)
	e.json("POST", path+"/check", nil, 200, &p)
	if p["last_status"] != "NOERROR" || p["last_checked_at"] == nil {
		t.Fatalf("after check = %v", p)
	}
	e.dns.Set(`mon.test. 300 IN A 192.0.2.1`, `mon.test. 300 IN A 192.0.2.2`)
	e.json("POST", path+"/check", nil, 200, &p)

	var alerts []database.AlertRow
	resp, _ := e.do("GET", "/api/v1/alerts?open=1", nil)
	if resp.Header.Get("X-Total-Count") != "1" {
		t.Errorf("alert total header = %q", resp.Header.Get("X-Total-Count"))
	}
	e.json("GET", "/api/v1/alerts?open=1", nil, 200, &alerts)
	if len(alerts) != 1 || alerts[0].Domain != "mon.test" || alerts[0].Acknowledged {
		t.Fatalf("alerts = %+v", alerts)
	}
	var changes listResponse
	e.json("GET", "/api/v1/changes?domain=mon.test", nil, 200, &changes)
	if changes.Total != 1 {
		t.Fatalf("changes = %+v", changes)
	}
	var tl []timelineItem
	e.json("GET", "/api/v1/timeline?domain=mon.test", nil, 200, &tl)
	if len(tl) != 1 || tl[0].Kind != "change" || !strings.Contains(tl[0].Detail, "+ mon.test. IN A 192.0.2.2") {
		t.Fatalf("timeline = %+v", tl)
	}

	var stats database.Stats
	e.json("GET", "/api/v1/stats", nil, 200, &stats)
	if stats.ActiveAlerts != 1 || stats.MonitoredDomains != 1 || stats.ActiveMonitors != 1 {
		t.Fatalf("stats = %+v", stats)
	}
	e.json("POST", fmt.Sprintf("/api/v1/alerts/%d/ack", alerts[0].ID), nil, 200, nil)
	e.errorMsg("POST", "/api/v1/alerts/9999/ack", nil, 404)
	e.json("GET", "/api/v1/alerts?open=1", nil, 200, &alerts)
	if len(alerts) != 0 {
		t.Error("acknowledged alert still open")
	}
	e.json("GET", "/api/v1/alerts", nil, 200, &alerts)
	if len(alerts) != 1 || !alerts[0].Acknowledged {
		t.Error("acknowledged alert must remain in the full list")
	}

	e.json("PATCH", path, map[string]interface{}{"is_active": false, "interval_seconds": 900}, 200, &p)
	if p["is_active"] != false || p["interval_seconds"].(float64) != 900 {
		t.Fatalf("patched = %v", p)
	}
	e.errorMsg("PATCH", path, map[string]interface{}{}, 400)
	e.errorMsg("PATCH", path, map[string]interface{}{"interval_seconds": 1}, 400)
	e.errorMsg("PATCH", "/api/v1/monitors/999", map[string]interface{}{"is_active": true}, 404)

	var list []map[string]interface{}
	e.json("GET", "/api/v1/monitors", nil, 200, &list)
	if len(list) != 1 || list[0]["is_active"] != false || list[0]["domain"] != "mon.test" || list[0]["type"] != "A" {
		t.Fatalf("legacy monitor list shape broken: %v", list)
	}
	e.json("DELETE", path, nil, 200, nil)
	e.errorMsg("DELETE", path, nil, 404)
	e.errorMsg("POST", "/api/v1/monitors/999/check", nil, 404)
}

func TestHistorySearchAndExport(t *testing.T) {
	e := newEnv(t, `h.test. 300 IN A 192.0.2.1`, `h.test. 300 IN TXT "hello"`)
	for _, ty := range []string{"A", "TXT", "MX"} {
		e.json("POST", "/api/v1/lookup", map[string]interface{}{"domain": "h.test", "types": []string{ty}, "resolver": e.dns.Addr}, 200, nil)
	}
	var rows []database.HistoryRow
	resp, _ := e.do("GET", "/api/v1/history?type=TXT", nil)
	if resp.Header.Get("X-Total-Count") != "1" {
		t.Errorf("X-Total-Count = %q", resp.Header.Get("X-Total-Count"))
	}
	e.json("GET", "/api/v1/history?limit=2&sort=type&order=asc", nil, 200, &rows)
	if len(rows) != 2 || rows[0].Type != "A" {
		t.Fatalf("sorted history = %+v", rows)
	}
	e.json("GET", "/api/v1/history?q=hello", nil, 200, &rows)
	if len(rows) != 1 || rows[0].Type != "TXT" {
		t.Fatalf("record search = %+v", rows)
	}
	e.errorMsg("GET", "/api/v1/history?type=BOGUS", nil, 400)
	e.errorMsg("GET", "/api/v1/history?domain=bad%20domain", nil, 400)
	e.json("GET", "/api/v1/history?rcode=NXDOMAIN", nil, 200, &rows)
	if len(rows) != 0 {
		t.Error("rcode filter ignored")
	}
	_, b := e.do("GET", "/api/v1/history/export?format=csv&domain=h.test", nil)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 4 || !strings.Contains(string(b), "192.0.2.1") {
		t.Fatalf("csv export: %s", b)
	}
	resp, _ = e.do("GET", "/api/v1/history/export?format=json", nil)
	if !strings.Contains(resp.Header.Get("Content-Disposition"), "history.json") {
		t.Error("json export header")
	}
}

func TestSettings(t *testing.T) {
	e := newEnv(t)
	var s map[string]interface{}
	e.json("GET", "/api/v1/settings", nil, 200, &s)
	if s["default_resolver"] != "1.1.1.1:53" {
		t.Fatalf("defaults = %v", s)
	}
	e.json("PUT", "/api/v1/settings", map[string]interface{}{"default_resolver": "8.8.8.8", "timeout_ms": 1500, "retries": 1,
		"propagation_resolvers": []string{"1.1.1.1", "9.9.9.9", "1.1.1.1"}}, 200, &s)
	if s["default_resolver"] != "8.8.8.8:53" || s["timeout_ms"].(float64) != 1500 || len(s["propagation_resolvers"].([]interface{})) != 2 {
		t.Fatalf("saved = %v", s)
	}
	for _, bad := range []map[string]interface{}{
		{"timeout_ms": 5}, {"retries": 9}, {"default_resolver": "bad host"},
		{"propagation_resolvers": []string{"1.1.1.1"}}, {"webhook_url": "ftp://x"},
		{"webhook_enabled": true}, {"webhook_min_severity": "LOUD"},
	} {
		e.errorMsg("PUT", "/api/v1/settings", bad, 400)
	}
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer hook.Close()
	e.json("PUT", "/api/v1/settings", map[string]interface{}{"webhook_url": hook.URL, "webhook_enabled": true, "webhook_min_severity": "info"}, 200, &s)
	if s["webhook_enabled"] != true || s["webhook_min_severity"] != "INFO" {
		t.Fatalf("webhook settings = %v", s)
	}
	e.json("POST", "/api/v1/settings/webhook-test", map[string]interface{}{}, 200, nil)
	e.errorMsg("POST", "/api/v1/settings/webhook-test", map[string]interface{}{"url": "http://127.0.0.1:1/x"}, 502)
}

func TestCrossSiteProtections(t *testing.T) {
	e := newEnv(t)
	req, _ := http.NewRequest("POST", e.http.URL+"/api/v1/monitors", strings.NewReader(`{"domain":"x.test"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://evil.example")
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 403 {
		t.Errorf("cross-origin POST status = %d", resp.StatusCode)
	}
	req, _ = http.NewRequest("DELETE", e.http.URL+"/api/v1/monitors/1", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	if resp, _ = http.DefaultClient.Do(req); resp.StatusCode != 403 {
		t.Errorf("cross-site DELETE status = %d", resp.StatusCode)
	}
	// Same-origin browser requests work.
	req, _ = http.NewRequest("POST", e.http.URL+"/api/v1/monitors", strings.NewReader(`{"domain":"x.test","server":"127.0.0.1:5353"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", e.http.URL)
	if resp, _ = http.DefaultClient.Do(req); resp.StatusCode != 201 {
		t.Errorf("same-origin POST status = %d", resp.StatusCode)
	}
	// DNS rebinding: a loopback-bound server refuses foreign Host headers.
	req, _ = http.NewRequest("GET", e.http.URL+"/api/v1/stats", nil)
	req.Host = "evil.example"
	if resp, _ = http.DefaultClient.Do(req); resp.StatusCode != 403 {
		t.Errorf("foreign Host status = %d", resp.StatusCode)
	}
	// No CORS headers are ever emitted.
	resp, _ = e.do("GET", "/api/v1/stats", nil)
	if resp.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Error("wildcard CORS must be gone")
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "script-src 'self'") {
		t.Error("security headers missing")
	}
	// Oversized JSON bodies are rejected.
	big := bytes.Repeat([]byte("a"), 2<<20)
	resp, err := http.Post(e.http.URL+"/api/v1/lookup", "application/json", bytes.NewReader(append([]byte(`{"domain":"`), big...)))
	if err != nil || resp.StatusCode != 413 {
		t.Errorf("oversized body status = %v %v", resp.StatusCode, err)
	}
	resp, _ = http.Post(e.http.URL+"/api/v1/lookup", "text/plain", strings.NewReader(`{}`))
	if resp.StatusCode != 415 {
		t.Errorf("wrong content type status = %d", resp.StatusCode)
	}
}

// ---- PCAP ----

func upload(e *env, filename string, content []byte) (*http.Response, []byte) {
	e.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename=%q`, filename))
	h.Set("Content-Type", "application/octet-stream")
	part, _ := mw.CreatePart(h)
	part.Write(content)
	mw.Close()
	req, _ := http.NewRequest("POST", e.http.URL+"/api/v1/pcap", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func TestPcapUploadAnalysisAndExport(t *testing.T) {
	if _, err := os.Stat(workerBin()); err != nil {
		t.Skip("Rust worker not built")
	}
	e := newEnv(t)
	pcapBytes := testutil.PCAPFile(
		testutil.DNSFrame(7, "api.example.org", dns.TypeAAAA, false, 0, "10.0.0.5", "10.0.0.1", 50000, 53),
		testutil.DNSFrame(7, "api.example.org", dns.TypeAAAA, true, 0, "10.0.0.1", "10.0.0.5", 53, 50000),
		testutil.DNSFrame(8, "gone.example.org", dns.TypeA, true, dns.RcodeNameError, "10.0.0.1", "10.0.0.5", 53, 50001),
	)
	resp, b := upload(e, `../../etc/passwd`, pcapBytes)
	if resp.StatusCode != 200 {
		t.Fatalf("upload: %d %s", resp.StatusCode, b)
	}
	if strings.Contains(string(b), "/tmp") || strings.Contains(string(b), os.TempDir()) || strings.Contains(string(b), "upload-") {
		t.Errorf("response leaks a filesystem path: %s", b)
	}
	var out struct {
		File        string
		PacketsSeen int
		DnsMessages int
		Analysis    struct {
			ID           string `json:"id"`
			File         string `json:"file"`
			Queries      int    `json:"queries"`
			Responses    int    `json:"responses"`
			StoredEvents int    `json:"stored_events"`
		} `json:"analysis"`
	}
	json.Unmarshal(b, &out)
	if out.File != "passwd" || out.PacketsSeen != 3 || out.DnsMessages != 3 || out.Analysis.Queries != 1 || out.Analysis.Responses != 2 {
		t.Fatalf("summary = %+v", out)
	}
	id := out.Analysis.ID

	var ev struct {
		Items []map[string]interface{} `json:"items"`
		Total int                      `json:"total"`
	}
	e.json("GET", "/api/v1/pcap/analyses/"+id+"/events?rcode=NXDOMAIN", nil, 200, &ev)
	if ev.Total != 1 || ev.Items[0]["qname"] != "gone.example.org." {
		t.Fatalf("events = %+v", ev)
	}
	e.json("GET", "/api/v1/pcap/analyses/"+id+"/events?q=api.example&limit=1", nil, 200, &ev)
	if ev.Total != 2 || len(ev.Items) != 1 {
		t.Fatalf("search = %+v", ev)
	}
	e.errorMsg("GET", "/api/v1/pcap/analyses/"+id+"/events?event=bogus", nil, 400)
	_, csvb := e.do("GET", "/api/v1/pcap/analyses/"+id+"/export?format=csv&event=dns_query", nil)
	if !strings.Contains(string(csvb), "api.example.org.") || strings.Contains(string(csvb), "gone.example.org") {
		t.Fatalf("csv export: %s", csvb)
	}
	var list []map[string]interface{}
	e.json("GET", "/api/v1/pcap/analyses", nil, 200, &list)
	if len(list) != 1 {
		t.Fatal("analysis not listed")
	}
	e.errorMsg("GET", "/api/v1/pcap/analyses/..%2f..%2fetc%2fpasswd", nil, 404)
	e.errorMsg("GET", "/api/v1/pcap/analyses/0123456789abcdef", nil, 404)
	e.json("DELETE", "/api/v1/pcap/analyses/"+id, nil, 200, nil)
	e.errorMsg("GET", "/api/v1/pcap/analyses/"+id, nil, 404)

	// No temporary upload files are left behind.
	left, _ := filepath.Glob(filepath.Join(e.srv.pcapStore.Dir(), "upload-*"))
	if len(left) != 0 {
		t.Errorf("temp files left: %v", left)
	}
}

func TestPcapUploadRejections(t *testing.T) {
	if _, err := os.Stat(workerBin()); err != nil {
		t.Skip("Rust worker not built")
	}
	e := newEnv(t)
	check := func(name string, content []byte, want int, contains string) {
		t.Helper()
		resp, b := upload(e, name, content)
		if resp.StatusCode != want || !strings.Contains(string(b), contains) {
			t.Errorf("%s: status %d (want %d), body %s", name, resp.StatusCode, want, b)
		}
	}
	check("empty.pcap", nil, 400, "empty")
	check("ng.pcapng", append([]byte{0x0a, 0x0d, 0x0d, 0x0a}, make([]byte, 100)...), 415, "pcapng")
	check("fake.pcap", []byte("GIF89a this is not a capture"), 415, "Not a classic PCAP")
	check("trunc.pcap", testutil.PCAPFile()[:10], 422, "global header")
	check("hdr.pcap", testutil.PCAPFile(), 200, "PacketsSeen") // valid header, zero packets

	big := make([]byte, 51<<20)
	copy(big, testutil.PCAPFile())
	check("big.pcap", big, 413, "50 MB")

	// Not multipart at all.
	resp, _ := http.Post(e.http.URL+"/api/v1/pcap", "application/json", strings.NewReader("{}"))
	if resp.StatusCode != 400 {
		t.Errorf("non-multipart status = %d", resp.StatusCode)
	}
	// Multipart without the 'file' field.
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField("other", "x")
	mw.Close()
	resp, _ = http.Post(e.http.URL+"/api/v1/pcap", mw.FormDataContentType(), &buf)
	if resp.StatusCode != 400 {
		t.Errorf("missing file status = %d", resp.StatusCode)
	}
	left, _ := filepath.Glob(filepath.Join(e.srv.pcapStore.Dir(), "upload-*"))
	if len(left) != 0 {
		t.Errorf("temp files left after rejected uploads: %v", left)
	}
}

func TestPcapWorkerMissing(t *testing.T) {
	e := newEnv(t)
	e.srv.SetWorkerPath(filepath.Join(t.TempDir(), "absent"))
	resp, b := upload(e, "x.pcap", testutil.PCAPFile())
	if resp.StatusCode != 503 || strings.Contains(string(b), t.TempDir()) {
		t.Errorf("status %d body %s", resp.StatusCode, b)
	}
}
