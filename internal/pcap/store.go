package pcap

import (
	"bufio"
	"crypto/rand"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var idRe = regexp.MustCompile(`^[a-f0-9]{16}$`)

// ErrNoAnalysis is returned for unknown or expired analysis ids.
var ErrNoAnalysis = fmt.Errorf("analysis not found or expired")

type CountItem struct {
	Label string `json:"label"`
	Count int    `json:"count"`
}

type Meta struct {
	ID           string      `json:"id"`
	File         string      `json:"file"` // client-supplied name, display only
	SizeBytes    int64       `json:"size_bytes"`
	CreatedAt    string      `json:"created_at"`
	PacketsSeen  uint64      `json:"packets_seen"`
	DNSMessages  uint64      `json:"dns_messages"`
	ParseErrors  uint64      `json:"parse_errors"`
	StoredEvents int         `json:"stored_events"`
	Trimmed      bool        `json:"events_trimmed"`
	Queries      int         `json:"queries"`
	Responses    int         `json:"responses"`
	TopNames     []CountItem `json:"top_names"`
	QTypes       []CountItem `json:"qtypes"`
	Rcodes       []CountItem `json:"rcodes"`
	Transports   []CountItem `json:"transports"`
}

// Store keeps analysis results (a JSONL event file plus a small metadata file)
// in a private directory and prunes old ones.
type Store struct {
	dir string
	mu  sync.Mutex
}

func NewStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0750); err != nil {
		return nil, fmt.Errorf("failed to create pcap result directory: %w", err)
	}
	return &Store{dir: dir}, nil
}

func (s *Store) Dir() string { return s.dir }

func (s *Store) NewID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Store) EventsPath(id string) string { return filepath.Join(s.dir, id+".jsonl") }
func (s *Store) metaPath(id string) string   { return filepath.Join(s.dir, id+".json") }

func (s *Store) SaveMeta(m *Meta) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return os.WriteFile(s.metaPath(m.ID), b, 0600)
}

func (s *Store) Meta(id string) (*Meta, error) {
	if !idRe.MatchString(id) {
		return nil, ErrNoAnalysis
	}
	b, err := os.ReadFile(s.metaPath(id))
	if err != nil {
		return nil, ErrNoAnalysis
	}
	var m Meta
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, ErrNoAnalysis
	}
	return &m, nil
}

func (s *Store) List() []*Meta {
	entries, _ := os.ReadDir(s.dir)
	out := []*Meta{}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		if m, err := s.Meta(strings.TrimSuffix(name, ".json")); err == nil {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out
}

func (s *Store) Delete(id string) {
	if idRe.MatchString(id) {
		os.Remove(s.EventsPath(id))
		os.Remove(s.metaPath(id))
	}
}

// Cleanup keeps at most keep analyses and drops anything older than maxAge.
func (s *Store) Cleanup(keep int, maxAge time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	metas := s.List()
	cutoff := time.Now().UTC().Add(-maxAge).Format(time.RFC3339)
	for i, m := range metas {
		if i >= keep || m.CreatedAt < cutoff {
			s.Delete(m.ID)
		}
	}
}

// EventFilter selects events from a stored analysis.
type EventFilter struct {
	Q         string // substring of name / address
	Event     string
	Qtype     string
	Rcode     string
	Transport string
	Offset    int
	Limit     int // 0 = unlimited (exports)
}

func (f EventFilter) match(ev *PcapEvent) bool {
	if f.Event != "" && ev.Event != f.Event {
		return false
	}
	if f.Qtype != "" && (ev.Qtype == nil || !strings.EqualFold(*ev.Qtype, f.Qtype)) {
		return false
	}
	if f.Rcode != "" && (ev.Rcode == nil || !strings.EqualFold(*ev.Rcode, f.Rcode)) {
		return false
	}
	if f.Transport != "" && (ev.Transport == nil || !strings.EqualFold(*ev.Transport, f.Transport)) {
		return false
	}
	if f.Q != "" {
		q := strings.ToLower(f.Q)
		hit := false
		for _, p := range []*string{ev.Qname, ev.SrcIP, ev.DstIP, ev.Error} {
			if p != nil && strings.Contains(strings.ToLower(*p), q) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

// scan streams the events file, calling fn for each matching event.
func (s *Store) scan(id string, fn func(ev *PcapEvent) bool, f EventFilter) error {
	if !idRe.MatchString(id) {
		return ErrNoAnalysis
	}
	file, err := os.Open(s.EventsPath(id))
	if err != nil {
		return ErrNoAnalysis
	}
	defer file.Close()
	r := bufio.NewReaderSize(file, 128*1024)
	for {
		line, err := readLine(r, 1<<20)
		if len(line) > 0 {
			var ev PcapEvent
			if json.Unmarshal(line, &ev) == nil && f.match(&ev) {
				if !fn(&ev) {
					return nil
				}
			}
		}
		if err != nil {
			return nil
		}
	}
}

// Query returns one page of matching events and the total number of matches.
func (s *Store) Query(id string, f EventFilter) ([]PcapEvent, int, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	out := []PcapEvent{}
	total := 0
	err := s.scan(id, func(ev *PcapEvent) bool {
		if total >= f.Offset && len(out) < f.Limit {
			out = append(out, *ev)
		}
		total++
		return true
	}, f)
	return out, total, err
}

// Export streams all matching events as "json" (array) or "csv".
func (s *Store) Export(id, format string, f EventFilter, w io.Writer) error {
	switch format {
	case "csv":
		cw := csv.NewWriter(w)
		cw.Write([]string{"timestamp_utc", "event", "src_ip", "src_port", "dst_ip", "dst_port", "transport",
			"dns_id", "is_response", "rcode", "qname", "qtype", "packet_len", "error"})
		err := s.scan(id, func(ev *PcapEvent) bool {
			cw.Write([]string{
				FormatTimestamp(ev.TimestampUs), ev.Event, str(ev.SrcIP), num(ev.SrcPort), str(ev.DstIP), num(ev.DstPort),
				str(ev.Transport), num(ev.DnsID), boolStr(ev.IsResponse), str(ev.Rcode),
				csvSafe(str(ev.Qname)), str(ev.Qtype), num(ev.PacketLen), csvSafe(str(ev.Error)),
			})
			return true
		}, f)
		cw.Flush()
		if err != nil {
			return err
		}
		return cw.Error()
	case "json":
		bw := bufio.NewWriter(w)
		bw.WriteString("[")
		first := true
		enc := json.NewEncoder(bw)
		err := s.scan(id, func(ev *PcapEvent) bool {
			if !first {
				bw.WriteString(",")
			}
			first = false
			enc.Encode(ev)
			return true
		}, f)
		bw.WriteString("]")
		bw.Flush()
		return err
	}
	return fmt.Errorf("unsupported export format %q", format)
}

// ComputeStats makes one pass over the stored events for summary breakdowns.
func (s *Store) ComputeStats(m *Meta) error {
	const maxDistinct = 20000
	names := map[string]int{}
	qtypes := map[string]int{}
	rcodes := map[string]int{}
	trans := map[string]int{}
	err := s.scan(m.ID, func(ev *PcapEvent) bool {
		switch ev.Event {
		case "dns_query":
			m.Queries++
		case "dns_response":
			m.Responses++
		}
		if ev.Event == "dns_query" && ev.Qname != nil {
			if _, ok := names[*ev.Qname]; ok || len(names) < maxDistinct {
				names[strings.ToLower(*ev.Qname)]++
			}
		}
		if ev.Qtype != nil && ev.Event == "dns_query" {
			qtypes[*ev.Qtype]++
		}
		if ev.Rcode != nil && ev.Event == "dns_response" {
			rcodes[*ev.Rcode]++
		}
		if ev.Transport != nil && strings.HasPrefix(ev.Event, "dns_") {
			trans[*ev.Transport]++
		}
		return true
	}, EventFilter{})
	m.TopNames, m.QTypes, m.Rcodes, m.Transports = top(names, 10), top(qtypes, 12), top(rcodes, 12), top(trans, 4)
	return err
}

func top(m map[string]int, n int) []CountItem {
	items := make([]CountItem, 0, len(m))
	for k, v := range m {
		items = append(items, CountItem{k, v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Count != items[j].Count {
			return items[i].Count > items[j].Count
		}
		return items[i].Label < items[j].Label
	})
	if len(items) > n {
		items = items[:n]
	}
	return items
}

// IsClassicPCAP checks the magic number (both byte orders, micro/nano timestamps).
func IsClassicPCAP(header []byte) bool {
	if len(header) < 4 {
		return false
	}
	m := [4]byte{header[0], header[1], header[2], header[3]}
	switch m {
	case [4]byte{0xd4, 0xc3, 0xb2, 0xa1}, [4]byte{0xa1, 0xb2, 0xc3, 0xd4},
		[4]byte{0x4d, 0x3c, 0xb2, 0xa1}, [4]byte{0xa1, 0xb2, 0x3c, 0x4d}:
		return true
	}
	return false
}

// IsPCAPNG detects the pcapng section header block so a precise message can be shown.
func IsPCAPNG(header []byte) bool {
	return len(header) >= 4 && header[0] == 0x0a && header[1] == 0x0d && header[2] == 0x0d && header[3] == 0x0a
}

func FormatTimestamp(us *uint64) string {
	if us == nil {
		return ""
	}
	return time.UnixMicro(int64(*us)).UTC().Format("2006-01-02T15:04:05.000000Z")
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func boolStr(p *bool) string {
	if p == nil {
		return ""
	}
	return strconv.FormatBool(*p)
}

type integer interface {
	~uint8 | ~uint16 | ~int
}

func num[T integer](p *T) string {
	if p == nil {
		return ""
	}
	return strconv.Itoa(int(*p))
}

// csvSafe neutralises spreadsheet formula injection from attacker-controlled names.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}
