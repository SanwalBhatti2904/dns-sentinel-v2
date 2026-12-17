package pcap

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"dns-sentinel/internal/testutil"
	"github.com/miekg/dns"
)

func workerBin() string { return filepath.Join("..", "..", DefaultWorkerPath()) }

var worker = workerBin()

func needWorker(t *testing.T) {
	t.Helper()
	if !WorkerAvailable(worker) {
		t.Skip("Rust worker not built (run `make build-rust`)")
	}
}

func writeTemp(t *testing.T, data []byte) string {
	p := filepath.Join(t.TempDir(), "in.pcap")
	if err := os.WriteFile(p, data, 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func samplePCAP() []byte {
	return testutil.PCAPFile(
		testutil.DNSFrame(1, "example.com", dns.TypeA, false, 0, "192.0.2.1", "192.0.2.53", 40000, 53),
		testutil.DNSFrame(1, "example.com", dns.TypeA, true, 0, "192.0.2.53", "192.0.2.1", 53, 40000),
		testutil.DNSFrame(2, "evil.example.net", dns.TypeTXT, false, 0, "192.0.2.1", "192.0.2.53", 40001, 53),
		testutil.DNSFrame(2, "evil.example.net", dns.TypeTXT, true, dns.RcodeNameError, "192.0.2.53", "192.0.2.1", 53, 40001),
		testutil.UDPFrame([]byte("not dns"), "192.0.2.1", "192.0.2.9", 5000, 6000),
		testutil.UDPFrame([]byte{1, 2, 3}, "192.0.2.1", "192.0.2.53", 5001, 53), // malformed DNS
	)
}

func TestAnalyzeVerboseKeepsCLIBehaviour(t *testing.T) {
	needWorker(t)
	sum, err := Analyze(writeTemp(t, samplePCAP()), worker, true)
	if err != nil {
		t.Fatal(err)
	}
	if sum.PacketsSeen != 6 || sum.DnsMessages != 4 || sum.ParseErrors != 1 {
		t.Fatalf("summary = %+v", sum)
	}
	if len(sum.Events) != 5 { // 4 DNS events + 1 parse_error
		t.Fatalf("events = %d", len(sum.Events))
	}
	quiet, _ := Analyze(writeTemp(t, samplePCAP()), worker, false)
	if len(quiet.Events) != 0 {
		t.Error("non-verbose run must not keep events")
	}
}

func TestAnalyzeToFileAndStoreQueries(t *testing.T) {
	needWorker(t)
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	id := st.NewID()
	res, err := AnalyzeToFile(writeTemp(t, samplePCAP()), worker, st.EventsPath(id))
	if err != nil {
		t.Fatal(err)
	}
	if res.StoredEvents != 5 || res.EventsTrimmed {
		t.Fatalf("stored = %d trimmed=%v", res.StoredEvents, res.EventsTrimmed)
	}
	meta := &Meta{ID: id, File: "x.pcap", CreatedAt: "2026-01-01T00:00:00Z", PacketsSeen: res.Summary.PacketsSeen}
	if err := st.ComputeStats(meta); err != nil {
		t.Fatal(err)
	}
	if meta.Queries != 2 || meta.Responses != 2 {
		t.Fatalf("counts: %+v", meta)
	}
	if len(meta.Rcodes) != 2 || len(meta.QTypes) != 2 || len(meta.TopNames) != 2 || meta.Transports[0].Label != "udp" {
		t.Fatalf("breakdowns: %+v", meta)
	}
	st.SaveMeta(meta)
	if got, err := st.Meta(id); err != nil || got.File != "x.pcap" {
		t.Fatalf("meta round trip: %v", err)
	}

	cases := []struct {
		name string
		f    EventFilter
		want int
	}{
		{"all", EventFilter{}, 5},
		{"queries", EventFilter{Event: "dns_query"}, 2},
		{"search name", EventFilter{Q: "EVIL"}, 2},
		{"search ip", EventFilter{Q: "192.0.2.53"}, 5},
		{"qtype", EventFilter{Qtype: "txt"}, 2},
		{"rcode", EventFilter{Rcode: "NXDOMAIN"}, 1},
		{"errors", EventFilter{Event: "parse_error"}, 1},
		{"no match", EventFilter{Q: "zzz"}, 0},
	}
	for _, c := range cases {
		_, total, err := st.Query(id, c.f)
		if err != nil || total != c.want {
			t.Errorf("%s: total=%d want %d (%v)", c.name, total, c.want, err)
		}
	}
	page, total, _ := st.Query(id, EventFilter{Limit: 2, Offset: 3})
	if total != 5 || len(page) != 2 {
		t.Errorf("paging: total=%d len=%d", total, len(page))
	}

	var buf bytes.Buffer
	if err := st.Export(id, "csv", EventFilter{Event: "dns_query"}, &buf); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil || len(rows) != 3 || rows[1][10] != "example.com." {
		t.Fatalf("csv export: %v %v", rows, err)
	}
	buf.Reset()
	if err := st.Export(id, "json", EventFilter{}, &buf); err != nil {
		t.Fatal(err)
	}
	var arr []map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &arr); err != nil || len(arr) != 5 {
		t.Fatalf("json export: %v %d", err, len(arr))
	}
	if st.Export(id, "xml", EventFilter{}, &buf) == nil {
		t.Error("unsupported export format accepted")
	}

	if _, err := st.Meta("../../etc/passwd"); err == nil {
		t.Error("path traversal id accepted")
	}
	if _, _, err := st.Query("../x", EventFilter{}); err == nil {
		t.Error("path traversal id accepted by Query")
	}
	st.Delete(id)
	if _, err := st.Meta(id); err == nil {
		t.Error("deleted analysis still readable")
	}
}

func TestAnalyzeErrors(t *testing.T) {
	needWorker(t)
	if _, err := Analyze(writeTemp(t, nil), worker, false); err == nil || !strings.Contains(err.Error(), "PCAP analysis failed") {
		t.Errorf("empty file: %v", err)
	}
	if _, err := Analyze(writeTemp(t, []byte("this is definitely not a pcap file at all")), worker, false); err == nil {
		t.Error("garbage accepted")
	}
	if _, err := Analyze(filepath.Join(t.TempDir(), "missing.pcap"), worker, false); err == nil {
		t.Error("missing file accepted")
	}
	if _, err := Analyze("x", filepath.Join(t.TempDir(), "no-worker"), false); err == nil || !strings.Contains(err.Error(), "make build-rust") {
		t.Errorf("missing worker message: %v", err)
	}
	st, _ := NewStore(t.TempDir())
	id := st.NewID()
	if _, err := AnalyzeToFile(writeTemp(t, nil), worker, st.EventsPath(id)); err == nil {
		t.Error("expected failure")
	}
	if _, err := os.Stat(st.EventsPath(id)); !os.IsNotExist(err) {
		t.Error("failed analysis must not leave a result file behind")
	}
}

func TestMagicDetection(t *testing.T) {
	for _, m := range [][]byte{{0xd4, 0xc3, 0xb2, 0xa1}, {0xa1, 0xb2, 0xc3, 0xd4}, {0x4d, 0x3c, 0xb2, 0xa1}, {0xa1, 0xb2, 0x3c, 0x4d}} {
		if !IsClassicPCAP(m) {
			t.Errorf("% x not recognised", m)
		}
	}
	if IsClassicPCAP([]byte{1, 2, 3}) || IsClassicPCAP([]byte("GIF8")) {
		t.Error("false positive")
	}
	if !IsPCAPNG([]byte{0x0a, 0x0d, 0x0d, 0x0a}) || IsPCAPNG([]byte{0xd4, 0xc3, 0xb2, 0xa1}) {
		t.Error("pcapng detection wrong")
	}
}

func TestCSVFormulaInjectionNeutralised(t *testing.T) {
	if csvSafe("=cmd|' /C calc'!A0") != "'=cmd|' /C calc'!A0" || csvSafe("+1") != "'+1" || csvSafe("ok") != "ok" {
		t.Error("csvSafe")
	}
}

// The independent Python generator (scripts/gen_test_pcap.py) builds a capture
// without using any Go code, so it cross-checks the worker against a second implementation.
func TestWorkerOnPythonGeneratedCapture(t *testing.T) {
	needWorker(t)
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available")
	}
	out := filepath.Join(t.TempDir(), "gen.pcap")
	if b, err := exec.Command(py, filepath.Join("..", "..", "scripts", "gen_test_pcap.py"), out).CombinedOutput(); err != nil {
		t.Skipf("generator failed: %v %s", err, b)
	}
	sum, err := Analyze(out, worker, true)
	if err != nil {
		t.Fatal(err)
	}
	if sum.PacketsSeen != 5 || sum.DnsMessages != 4 || sum.ParseErrors != 0 || len(sum.Events) != 4 {
		t.Fatalf("summary = %+v events=%d", sum, len(sum.Events))
	}
	q := 0
	for _, e := range sum.Events {
		if e.Event == "dns_query" {
			q++
		}
	}
	if q != 2 {
		t.Errorf("queries = %d, want 2", q)
	}
}
