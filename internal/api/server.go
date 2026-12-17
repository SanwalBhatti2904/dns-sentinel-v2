package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"dns-sentinel/internal/config"
	"dns-sentinel/internal/database"
	"dns-sentinel/internal/dns"
	"dns-sentinel/internal/logger"
	"dns-sentinel/internal/monitoring"
	"dns-sentinel/internal/notify"
	"dns-sentinel/internal/pcap"
)

const (
	maxJSONBody    = 1 << 20 // 1 MiB
	maxPcapBytes   = 50 << 20
	defaultVersion = "dev"
)

type Server struct {
	db         *database.DB
	port       string
	host       string
	cfg        *config.Config
	templates  map[string]*template.Template
	webDir     string
	workerPath string
	version    string
	startedAt  time.Time

	pcapStore *pcap.Store
	monitor   *monitoring.Manager
	notifier  *notify.Notifier

	dnsSem      chan struct{} // bounds concurrent DNS-heavy API requests
	analysisSem chan struct{} // one PCAP analysis at a time
	httpServer  *http.Server
}

// NewServer keeps the 0.5.x signature. Defaults: loopback bind, ./web assets,
// bin/dns-pcap-worker (.exe on Windows).
func NewServer(db *database.DB, port string) *Server {
	webDir := "web"
	if v := os.Getenv("DNS_SENTINEL_WEB_DIR"); v != "" {
		webDir = v
	}
	worker := pcap.DefaultWorkerPath()
	if v := os.Getenv("DNS_SENTINEL_PCAP_WORKER"); v != "" {
		worker = v
	}
	s := &Server{
		db:          db,
		port:        port,
		host:        "127.0.0.1",
		cfg:         config.DefaultConfig(),
		webDir:      webDir,
		workerPath:  worker,
		version:     defaultVersion,
		startedAt:   time.Now(),
		dnsSem:      make(chan struct{}, 8),
		analysisSem: make(chan struct{}, 1),
		notifier:    notify.New(db),
	}
	s.loadTemplates()

	dir := filepath.Join(filepath.Dir(db.Path()), "pcap_results")
	if st, err := pcap.NewStore(dir); err != nil {
		logger.Warn("PCAP result store unavailable: %v", err)
	} else {
		s.pcapStore = st
		st.Cleanup(10, 24*time.Hour)
	}
	return s
}

func (s *Server) SetVersion(v string)              { s.version = v }
func (s *Server) SetHost(h string)                 { s.host = h }
func (s *Server) SetWorkerPath(p string)           { s.workerPath = p }
func (s *Server) SetMonitor(m *monitoring.Manager) { s.monitor = m }
func (s *Server) Notifier() *notify.Notifier       { return s.notifier }

// ensureMonitor lazily creates an (unstarted) manager so "check now" works
// even when the background scheduler is disabled.
func (s *Server) ensureMonitor() *monitoring.Manager {
	if s.monitor == nil {
		s.monitor = monitoring.NewManager(s.db, s.cfg, 2)
		s.monitor.SetAlertHook(s.notifier.Notify)
	}
	return s.monitor
}

func (s *Server) loadTemplates() {
	s.templates = map[string]*template.Template{}
	layout := filepath.Join(s.webDir, "templates", "layout.html")
	for _, p := range pages {
		t, err := template.ParseFiles(layout, filepath.Join(s.webDir, "templates", "page-"+p.Key+".html"))
		if err != nil {
			logger.Warn("Template for page %q not loaded: %v", p.Key, err)
			continue
		}
		s.templates[p.Key] = t
	}
}

// Handler assembles the routes and the middleware stack.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Pages
	for _, p := range pages {
		p := p
		mux.HandleFunc(p.Path, func(w http.ResponseWriter, r *http.Request) { s.renderPage(w, r, p) })
	}
	fs := http.FileServer(http.Dir(filepath.Join(s.webDir, "static")))
	mux.Handle("/static/", http.StripPrefix("/static/", noCacheMiddleware(fs)))

	// Core
	mux.HandleFunc("/api/v1/health", s.handleHealth)
	mux.HandleFunc("/api/v1/stats", s.handleStats)
	mux.HandleFunc("/api/v1/config", s.handleConfig)
	mux.HandleFunc("/api/v1/scoring", s.handleScoring)
	mux.HandleFunc("/api/v1/settings", s.handleSettings)
	mux.HandleFunc("/api/v1/settings/webhook-test", s.handleWebhookTest)
	mux.HandleFunc("/api/v1/analytics/", s.handleAnalytics)

	// DNS workspace
	mux.HandleFunc("/api/v1/lookup", s.handleLookup)
	mux.HandleFunc("/api/v1/propagation", s.handlePropagation)
	mux.HandleFunc("/api/v1/security/analyze", s.handleSecurityAnalyze)
	mux.HandleFunc("/api/v1/investigations", s.handleInvestigations)
	mux.HandleFunc("/api/v1/investigations/compare", s.handleCompare)
	mux.HandleFunc("/api/v1/investigations/", s.handleInvestigationItem)
	mux.HandleFunc("/api/v1/findings", s.handleFindings)
	mux.HandleFunc("/api/v1/findings/export", s.handleFindingsExport)
	mux.HandleFunc("/api/v1/timeline", s.handleTimeline)

	// History, monitoring, alerts
	mux.HandleFunc("/api/v1/history", s.handleHistory)
	mux.HandleFunc("/api/v1/history/export", s.handleHistoryExport)
	mux.HandleFunc("/api/v1/changes", s.handleChanges)
	mux.HandleFunc("/api/v1/monitors", s.handleMonitors)
	mux.HandleFunc("/api/v1/monitors/", s.handleMonitorItem)
	mux.HandleFunc("/api/v1/alerts", s.handleAlerts)
	mux.HandleFunc("/api/v1/alerts/", s.handleAlertItem)

	// PCAP
	mux.HandleFunc("/api/v1/pcap", s.handlePcapUpload)
	mux.HandleFunc("/api/v1/pcap/analyses", s.handlePcapList)
	mux.HandleFunc("/api/v1/pcap/analyses/", s.handlePcapItem)

	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		s.writeError(w, http.StatusNotFound, "Unknown API endpoint")
	})

	return recoverMiddleware(requestIDMiddleware(loggingMiddleware(
		securityHeadersMiddleware(hostGuard(s.host)(originGuard(mux))))))
}

func (s *Server) Start() error {
	addr := net.JoinHostPort(s.host, s.port)
	s.httpServer = &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       5 * time.Minute, // large PCAP uploads over slow links
		WriteTimeout:      3 * time.Minute,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	logger.Info("Starting HTTP API server on %s", addr)
	logger.Info("Dashboard available at http://%s", addr)
	if !isLoopback(s.host) {
		logger.Warn("Listening on non-loopback address %s: the dashboard has no authentication. Restrict access with a firewall or reverse proxy.", s.host)
	}
	err := s.httpServer.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) Shutdown(ctx context.Context) error {
	if s.httpServer == nil {
		return nil
	}
	return s.httpServer.Shutdown(ctx)
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// ---- pages ----

type navItem struct {
	Key, Path, Label, Icon string
}

var pages = []navItem{
	{"overview", "/", "Overview", "grid"},
	{"domain", "/domain", "Domain Intelligence", "globe"},
	{"investigations", "/investigations", "Investigations", "search"},
	{"monitoring", "/monitoring", "DNS Monitoring", "activity"},
	{"pcap", "/pcap", "PCAP Analyzer", "file"},
	{"security", "/security", "Security Findings", "shield"},
	{"history", "/history", "History", "clock"},
	{"reports", "/reports", "Reports", "report"},
	{"settings", "/settings", "Settings", "settings"},
}

type pageData struct {
	Version string // cache-busting token for static assets
	App     string
	Key     string
	Title   string
	Nav     []navItem
	Charts  bool // load the vendored Chart.js bundle
}

func (s *Server) renderPage(w http.ResponseWriter, r *http.Request, p navItem) {
	if r.URL.Path != p.Path {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	t, ok := s.templates[p.Key]
	if !ok {
		http.Error(w, "Page template is not available", http.StatusInternalServerError)
		return
	}
	data := pageData{Version: s.staticVersion(), App: s.version, Key: p.Key, Title: p.Label, Nav: pages, Charts: p.Key == "overview"}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, must-revalidate")
	if err := t.ExecuteTemplate(w, "layout", data); err != nil {
		logger.Error("Failed to render template %s: %v", p.Key, err)
	}
}

// handleDashboard is kept for compatibility with the 0.5.x test-suite.
func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	s.renderPage(w, r, pages[0])
}

func noCacheMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache, must-revalidate")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) staticVersion() string {
	info, err := os.Stat(filepath.Join(s.webDir, "static", "css", "app.css"))
	if err != nil {
		return "1"
	}
	return strconv.FormatInt(info.ModTime().Unix(), 36)
}

// ---- response helpers ----

func (s *Server) writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		logger.Error("Failed to encode JSON response: %v", err)
	}
}

func (s *Server) writeError(w http.ResponseWriter, status int, message string) {
	logger.Warn("API error: %s (status %d)", message, status)
	s.writeJSON(w, status, map[string]string{"error": message})
}

func (s *Server) internalError(w http.ResponseWriter, what string, err error) {
	// Details go to the log only; the browser gets a generic message.
	logger.Error("%s: %v", what, err)
	s.writeJSON(w, http.StatusInternalServerError, map[string]string{"error": what})
}

func (s *Server) methodNotAllowed(w http.ResponseWriter, allowed ...string) {
	w.Header().Set("Allow", strings.Join(allowed, ", "))
	s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
}

// decodeJSON reads a size-limited JSON body into v.
func (s *Server) decodeJSON(w http.ResponseWriter, r *http.Request, v interface{}) bool {
	ct := r.Header.Get("Content-Type")
	if ct != "" && !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		s.writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return false
	}
	body := http.MaxBytesReader(w, r.Body, maxJSONBody)
	dec := json.NewDecoder(body)
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		switch {
		case errors.As(err, &mbe):
			s.writeError(w, http.StatusRequestEntityTooLarge, "Request body is too large")
		case errors.Is(err, io.EOF):
			s.writeError(w, http.StatusBadRequest, "Request body is empty")
		default:
			s.writeError(w, http.StatusBadRequest, "Invalid JSON request body")
		}
		return false
	}
	return true
}

type listResponse struct {
	Items  interface{} `json:"items"`
	Total  int         `json:"total"`
	Limit  int         `json:"limit"`
	Offset int         `json:"offset"`
}

// ---- query parsing ----

func qInt(r *http.Request, name string, def, min, max int) int {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < min || n > max {
		return def
	}
	return n
}

// dateBounds converts YYYY-MM-DD inputs to inclusive canonical timestamps.
func dateBounds(r *http.Request) (from, to string, err error) {
	if v := r.URL.Query().Get("from"); v != "" {
		t, perr := time.Parse("2006-01-02", v)
		if perr != nil {
			return "", "", fmt.Errorf("'from' must be a date in YYYY-MM-DD format")
		}
		from = t.Format(database.TSLayout)
	}
	if v := r.URL.Query().Get("to"); v != "" {
		t, perr := time.Parse("2006-01-02", v)
		if perr != nil {
			return "", "", fmt.Errorf("'to' must be a date in YYYY-MM-DD format")
		}
		to = t.Add(24*time.Hour - time.Second).Format(database.TSLayout)
	}
	if from != "" && to != "" && from > to {
		return "", "", fmt.Errorf("'from' must not be after 'to'")
	}
	return
}

var validSeverities = map[string]bool{"CRITICAL": true, "WARNING": true, "INFO": true, "UNKNOWN": true}

// parseFilter builds a database.Filter from query parameters, validating every value.
func (s *Server) parseFilter(w http.ResponseWriter, r *http.Request, defLimit, maxLimit int) (database.Filter, bool) {
	q := r.URL.Query()
	f := database.Filter{
		Q:        strings.TrimSpace(q.Get("q")),
		Server:   strings.TrimSpace(q.Get("server")),
		Source:   strings.TrimSpace(q.Get("source")),
		Category: strings.ToUpper(strings.TrimSpace(q.Get("category"))),
		Tag:      strings.ToLower(strings.TrimSpace(q.Get("tag"))),
		Rcode:    strings.ToUpper(strings.TrimSpace(q.Get("rcode"))),
		Sort:     q.Get("sort"),
		Desc:     q.Get("order") != "asc",
		Limit:    qInt(r, "limit", defLimit, 1, maxLimit),
		Offset:   qInt(r, "offset", 0, 0, 1<<30),
	}
	if d := strings.TrimSpace(q.Get("domain")); d != "" {
		dom, err := dns.ValidateDomain(d)
		if err != nil {
			s.writeError(w, http.StatusBadRequest, "Invalid domain filter: "+err.Error())
			return f, false
		}
		f.Domain = dom
	}
	if t := strings.TrimSpace(q.Get("type")); t != "" {
		f.Type = strings.ToUpper(t)
		if _, err := dns.TypeFromString(f.Type); err != nil {
			s.writeError(w, http.StatusBadRequest, "Unsupported record type filter")
			return f, false
		}
	}
	if sev := strings.ToUpper(strings.TrimSpace(q.Get("severity"))); sev != "" {
		if !validSeverities[sev] {
			s.writeError(w, http.StatusBadRequest, "severity must be CRITICAL, WARNING, INFO or UNKNOWN")
			return f, false
		}
		f.Severity = sev
	}
	var err error
	if f.From, f.To, err = dateBounds(r); err != nil {
		s.writeError(w, http.StatusBadRequest, err.Error())
		return f, false
	}
	if q.Get("order") == "" {
		f.Desc = true
	}
	return f, true
}

// ---- resolver settings ----

type dnsParams struct {
	Resolver string
	Timeout  time.Duration
	Retries  int
}

// resolveParams applies the stored defaults when the request does not set a resolver.
func (s *Server) resolveParams(resolver string) (dnsParams, error) {
	p := dnsParams{Timeout: s.cfg.Timeout, Retries: s.cfg.Retries}
	if ms, err := strconv.Atoi(s.db.GetSetting("timeout_ms", "")); err == nil && ms >= 200 && ms <= 15000 {
		p.Timeout = time.Duration(ms) * time.Millisecond
	}
	if n, err := strconv.Atoi(s.db.GetSetting("retries", "")); err == nil && n >= 0 && n <= 5 {
		p.Retries = n
	}
	if strings.TrimSpace(resolver) == "" {
		resolver = s.db.GetSetting("default_resolver", "1.1.1.1")
	}
	r, err := dns.ValidateResolver(resolver)
	if err != nil {
		return p, err
	}
	p.Resolver = r
	return p, nil
}

// acquireDNS bounds concurrent DNS-heavy requests so a busy browser tab cannot
// exhaust sockets or CPU on a small machine.
func (s *Server) acquireDNS(r *http.Request) (func(), bool) {
	select {
	case s.dnsSem <- struct{}{}:
		return func() { <-s.dnsSem }, true
	case <-time.After(5 * time.Second):
		return nil, false
	case <-r.Context().Done():
		return nil, false
	}
}
