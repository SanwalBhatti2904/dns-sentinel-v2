package api

import (
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"

	"dns-sentinel/internal/database"
	"dns-sentinel/internal/dns"
	"dns-sentinel/internal/monitoring"
	"dns-sentinel/internal/notify"
	"dns-sentinel/internal/pcap"
	"dns-sentinel/internal/security"
)

var resolverPresets = []map[string]string{
	{"name": "Cloudflare", "address": "1.1.1.1"},
	{"name": "Google", "address": "8.8.8.8"},
	{"name": "Quad9", "address": "9.9.9.9"},
	{"name": "OpenDNS", "address": "208.67.222.222"},
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.methodNotAllowed(w, http.MethodGet)
		return
	}
	mon := map[string]interface{}{"scheduler_running": false, "workers": 0}
	if s.monitor != nil {
		mon["scheduler_running"] = s.monitor.Running()
		mon["workers"] = s.monitor.Workers()
	}
	status := "ok"
	if err := s.db.Ping(); err != nil {
		status = "degraded"
	}
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":         status,
		"version":        s.version,
		"uptime_seconds": int(time.Since(s.startedAt).Seconds()),
		"schema_version": s.db.SchemaVersion(),
		"monitoring":     mon,
		"pcap_worker":    pcap.WorkerAvailable(s.workerPath),
		"go_version":     runtime.Version(),
	})
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	s.writeJSON(w, http.StatusOK, s.db.Stats())
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.methodNotAllowed(w, http.MethodGet)
		return
	}
	p, _ := s.resolveParams("")
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"version":          s.version,
		"record_types":     dns.SupportedTypes,
		"default_types":    []string{"A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA"},
		"intervals":        monitoring.IntervalPresets,
		"min_interval":     monitoring.MinIntervalSeconds,
		"max_interval":     monitoring.MaxIntervalSeconds,
		"default_resolver": p.Resolver,
		"resolver_presets": resolverPresets,
		"pcap_max_bytes":   maxPcapBytes,
		"severities":       []string{"CRITICAL", "WARNING", "INFO", "UNKNOWN"},
		"scoring":          security.Methodology(),
	})
}

func (s *Server) handleScoring(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.methodNotAllowed(w, http.MethodGet)
		return
	}
	s.writeJSON(w, http.StatusOK, security.Methodology())
}

// ---- settings ----

func (s *Server) propagationResolvers() []string {
	if v := s.db.GetSetting("propagation_resolvers", ""); v != "" {
		var out []string
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return append([]string{}, s.cfg.DefaultServers...)
}

func (s *Server) settingsView() map[string]interface{} {
	p, _ := s.resolveParams("")
	mon := map[string]interface{}{"scheduler_running": false, "workers": 0}
	if s.monitor != nil {
		mon["scheduler_running"] = s.monitor.Running()
		mon["workers"] = s.monitor.Workers()
	}
	return map[string]interface{}{
		"default_resolver":      p.Resolver,
		"timeout_ms":            int(p.Timeout / time.Millisecond),
		"retries":               p.Retries,
		"propagation_resolvers": s.propagationResolvers(),
		"webhook_enabled":       s.db.GetSetting(notify.KeyEnabled, "0") == "1",
		"webhook_url":           s.db.GetSetting(notify.KeyURL, ""),
		"webhook_min_severity":  s.db.GetSetting(notify.KeyMinSeverity, "WARNING"),
		"system": map[string]interface{}{
			"version":        s.version,
			"schema_version": s.db.SchemaVersion(),
			"monitoring":     mon,
			"pcap_worker":    pcap.WorkerAvailable(s.workerPath),
		},
	}
}

type settingsRequest struct {
	DefaultResolver      *string   `json:"default_resolver"`
	TimeoutMs            *int      `json:"timeout_ms"`
	Retries              *int      `json:"retries"`
	PropagationResolvers *[]string `json:"propagation_resolvers"`
	WebhookEnabled       *bool     `json:"webhook_enabled"`
	WebhookURL           *string   `json:"webhook_url"`
	WebhookMinSeverity   *string   `json:"webhook_min_severity"`
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.writeJSON(w, http.StatusOK, s.settingsView())
	case http.MethodPut, http.MethodPost:
		var req settingsRequest
		if !s.decodeJSON(w, r, &req) {
			return
		}
		updates := map[string]string{}
		if req.DefaultResolver != nil {
			v, err := dns.ValidateResolver(*req.DefaultResolver)
			if err != nil {
				s.writeError(w, http.StatusBadRequest, "default_resolver: "+err.Error())
				return
			}
			updates["default_resolver"] = v
		}
		if req.TimeoutMs != nil {
			if *req.TimeoutMs < 200 || *req.TimeoutMs > 15000 {
				s.writeError(w, http.StatusBadRequest, "timeout_ms must be between 200 and 15000")
				return
			}
			updates["timeout_ms"] = strconv.Itoa(*req.TimeoutMs)
		}
		if req.Retries != nil {
			if *req.Retries < 0 || *req.Retries > 5 {
				s.writeError(w, http.StatusBadRequest, "retries must be between 0 and 5")
				return
			}
			updates["retries"] = strconv.Itoa(*req.Retries)
		}
		if req.PropagationResolvers != nil {
			list := []string{}
			seen := map[string]bool{}
			for _, in := range *req.PropagationResolvers {
				v, err := dns.ValidateResolver(in)
				if err != nil {
					s.writeError(w, http.StatusBadRequest, "propagation_resolvers: "+err.Error())
					return
				}
				if !seen[v] {
					seen[v] = true
					list = append(list, v)
				}
			}
			if len(list) < 2 || len(list) > 8 {
				s.writeError(w, http.StatusBadRequest, "propagation_resolvers needs between 2 and 8 distinct resolvers")
				return
			}
			updates["propagation_resolvers"] = strings.Join(list, ",")
		}
		if req.WebhookURL != nil {
			u := strings.TrimSpace(*req.WebhookURL)
			if u != "" {
				if err := notify.ValidateURL(u); err != nil {
					s.writeError(w, http.StatusBadRequest, err.Error())
					return
				}
			}
			updates[notify.KeyURL] = u
		}
		if req.WebhookMinSeverity != nil {
			sev := strings.ToUpper(*req.WebhookMinSeverity)
			if sev != "INFO" && sev != "WARNING" && sev != "CRITICAL" {
				s.writeError(w, http.StatusBadRequest, "webhook_min_severity must be INFO, WARNING or CRITICAL")
				return
			}
			updates[notify.KeyMinSeverity] = sev
		}
		if req.WebhookEnabled != nil {
			target := s.db.GetSetting(notify.KeyURL, "")
			if u, ok := updates[notify.KeyURL]; ok {
				target = u
			}
			if *req.WebhookEnabled && notify.ValidateURL(target) != nil {
				s.writeError(w, http.StatusBadRequest, "Set a valid webhook URL before enabling notifications")
				return
			}
			v := "0"
			if *req.WebhookEnabled {
				v = "1"
			}
			updates[notify.KeyEnabled] = v
		}
		for k, v := range updates {
			if err := s.db.SetSetting(k, v); err != nil {
				s.internalError(w, "Failed to save settings", err)
				return
			}
		}
		s.writeJSON(w, http.StatusOK, s.settingsView())
	default:
		s.methodNotAllowed(w, http.MethodGet, http.MethodPut)
	}
}

func (s *Server) handleWebhookTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.methodNotAllowed(w, http.MethodPost)
		return
	}
	var req struct {
		URL string `json:"url"`
	}
	if !s.decodeJSON(w, r, &req) {
		return
	}
	target := strings.TrimSpace(req.URL)
	if target == "" {
		target = s.db.GetSetting(notify.KeyURL, "")
	}
	if err := s.notifier.SendTest(target); err != nil {
		s.writeError(w, http.StatusBadGateway, "Webhook test failed: "+err.Error())
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]string{"status": "delivered"})
}

// ---- analytics ----

func (s *Server) handleAnalytics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.methodNotAllowed(w, http.MethodGet)
		return
	}
	days := qInt(r, "days", 30, 1, 365)
	name := strings.TrimPrefix(r.URL.Path, "/api/v1/analytics/")
	var (
		data interface{}
		err  error
	)
	switch name {
	case "activity":
		data, err = s.db.Activity(days)
	case "risk-trend":
		data, err = s.db.RiskTrend(days, qInt(r, "domains", 5, 1, 10))
	case "record-distribution":
		var rows []database.LabelCount
		rows, err = s.db.RecordDistribution(days)
		data = rows
	case "findings-severity":
		var rows []database.LabelCount
		rows, err = s.db.FindingsBySeverity()
		data = rows
	case "monitoring":
		data, err = s.db.MonitoringActivity(days)
	case "high-risk":
		var rows []database.RiskDomain
		rows, err = s.db.HighRiskDomains(qInt(r, "limit", 5, 1, 50))
		data = rows
	default:
		s.writeError(w, http.StatusNotFound, "Unknown analytics series")
		return
	}
	if err != nil {
		s.internalError(w, "Failed to compute analytics", err)
		return
	}
	s.writeJSON(w, http.StatusOK, data)
}
