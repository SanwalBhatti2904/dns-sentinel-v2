package api

import (
	"net/http"
	"strconv"
	"strings"

	"dns-sentinel/internal/database"
	"dns-sentinel/internal/monitoring"
	"dns-sentinel/internal/report"
)

// ---- history ----

func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	f, ok := s.parseFilter(w, r, 50, 500)
	if !ok {
		return
	}
	rows, total, err := s.db.SearchHistory(f, false)
	if err != nil {
		s.internalError(w, "Database query failed", err)
		return
	}
	// 0.5.x clients expect a bare array; the total is in a header.
	w.Header().Set("X-Total-Count", strconv.Itoa(total))
	s.writeJSON(w, http.StatusOK, rows)
}

func (s *Server) handleHistoryExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.methodNotAllowed(w, http.MethodGet)
		return
	}
	f, ok := s.parseFilter(w, r, 5000, 5000)
	if !ok {
		return
	}
	f.Offset = 0
	rows, _, err := s.db.SearchHistory(f, true)
	if err != nil {
		s.internalError(w, "Failed to export history", err)
		return
	}
	switch strings.ToLower(r.URL.Query().Get("format")) {
	case "csv":
		out := make([][]string, 0, len(rows))
		for _, h := range rows {
			out = append(out, []string{h.ScannedAt, h.Domain, h.Type, h.Server, h.Rcode, strconv.Itoa(h.LatencyMs), h.Source, h.Records})
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="dns-sentinel-history.csv"`)
		report.WriteTable(w, []string{"scanned_at", "domain", "type", "server", "rcode", "latency_ms", "source", "records"}, out)
	case "json", "":
		w.Header().Set("Content-Disposition", `attachment; filename="dns-sentinel-history.json"`)
		s.writeJSON(w, http.StatusOK, rows)
	default:
		s.writeError(w, http.StatusBadRequest, "format must be json or csv")
	}
}

func (s *Server) handleChanges(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.methodNotAllowed(w, http.MethodGet)
		return
	}
	f, ok := s.parseFilter(w, r, 25, 200)
	if !ok {
		return
	}
	rows, total, err := s.db.ListChanges(f)
	if err != nil {
		s.internalError(w, "Failed to list changes", err)
		return
	}
	s.writeJSON(w, http.StatusOK, listResponse{Items: rows, Total: total, Limit: f.Limit, Offset: f.Offset})
}

// ---- monitoring ----

func profileJSON(p *monitoring.Profile) map[string]interface{} {
	m := map[string]interface{}{
		"id":               p.ID,
		"domain":           p.Domain,
		"type":             p.Type,
		"server":           p.Server,
		"interval_seconds": p.IntervalSeconds,
		"is_active":        p.Active,
		"created_at":       p.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"),
		"last_checked_at":  nil,
		"last_status":      p.LastStatus,
		"last_error":       p.LastError,
		"last_latency_ms":  nil,
	}
	if p.LastCheckedAt != nil {
		m["last_checked_at"] = p.LastCheckedAt.UTC().Format("2006-01-02T15:04:05Z")
	}
	if p.LastLatencyMs != nil {
		m["last_latency_ms"] = *p.LastLatencyMs
	}
	return m
}

func (s *Server) handleMonitors(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		profiles, err := monitoring.List(s.db)
		if err != nil {
			s.internalError(w, "Failed to list monitoring profiles", err)
			return
		}
		out := make([]map[string]interface{}, 0, len(profiles))
		for _, p := range profiles {
			out = append(out, profileJSON(p))
		}
		s.writeJSON(w, http.StatusOK, out)
	case http.MethodPost:
		var req struct {
			Domain          string `json:"domain"`
			Type            string `json:"type"`
			Server          string `json:"server"`
			IntervalSeconds int    `json:"interval_seconds"`
		}
		if !s.decodeJSON(w, r, &req) {
			return
		}
		if req.IntervalSeconds == 0 {
			req.IntervalSeconds = 300
		}
		if req.Server == "" {
			p, _ := s.resolveParams("")
			req.Server = p.Resolver
		}
		p, err := monitoring.Create(s.db, req.Domain, req.Type, req.Server, req.IntervalSeconds)
		switch err {
		case nil:
			w.Header().Set("Location", "/api/v1/monitors/"+strconv.Itoa(p.ID))
			s.writeJSON(w, http.StatusCreated, profileJSON(p))
		case monitoring.ErrDuplicate:
			s.writeError(w, http.StatusConflict, err.Error())
		default:
			s.writeError(w, http.StatusBadRequest, err.Error())
		}
	default:
		s.methodNotAllowed(w, http.MethodGet, http.MethodPost)
	}
}

func (s *Server) handleMonitorItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/monitors/"), "/")
	parts := strings.Split(rest, "/")
	id, err := strconv.Atoi(parts[0])
	if err != nil || id < 1 {
		s.writeError(w, http.StatusBadRequest, "Invalid monitor id")
		return
	}
	notFound := func() { s.writeError(w, http.StatusNotFound, "Monitoring profile not found") }

	if len(parts) == 2 && parts[1] == "check" {
		if r.Method != http.MethodPost {
			s.methodNotAllowed(w, http.MethodPost)
			return
		}
		release, ok := s.acquireDNS(r)
		if !ok {
			s.writeError(w, http.StatusServiceUnavailable, "Server is busy; try again shortly")
			return
		}
		defer release()
		p, err := s.ensureMonitor().CheckNow(id)
		if err == monitoring.ErrNotFound {
			notFound()
			return
		} else if err != nil {
			s.internalError(w, "Check failed", err)
			return
		}
		s.writeJSON(w, http.StatusOK, profileJSON(p))
		return
	}
	if len(parts) != 1 {
		s.writeError(w, http.StatusNotFound, "Unknown API endpoint")
		return
	}

	switch r.Method {
	case http.MethodGet:
		p, err := monitoring.Get(s.db, id)
		if err == monitoring.ErrNotFound {
			notFound()
			return
		} else if err != nil {
			s.internalError(w, "Failed to load profile", err)
			return
		}
		s.writeJSON(w, http.StatusOK, profileJSON(p))
	case http.MethodPatch, http.MethodPut:
		var req struct {
			Active          *bool `json:"is_active"`
			IntervalSeconds *int  `json:"interval_seconds"`
		}
		if !s.decodeJSON(w, r, &req) {
			return
		}
		if req.Active == nil && req.IntervalSeconds == nil {
			s.writeError(w, http.StatusBadRequest, "Provide is_active and/or interval_seconds")
			return
		}
		if req.IntervalSeconds != nil {
			if err := monitoring.SetInterval(s.db, id, *req.IntervalSeconds); err == monitoring.ErrNotFound {
				notFound()
				return
			} else if err != nil {
				s.writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		if req.Active != nil {
			if err := monitoring.SetActive(s.db, id, *req.Active); err == monitoring.ErrNotFound {
				notFound()
				return
			} else if err != nil {
				s.internalError(w, "Failed to update profile", err)
				return
			}
		}
		p, _ := monitoring.Get(s.db, id)
		s.writeJSON(w, http.StatusOK, profileJSON(p))
	case http.MethodDelete:
		if err := monitoring.Delete(s.db, id); err == monitoring.ErrNotFound {
			notFound()
			return
		} else if err != nil {
			s.internalError(w, "Failed to delete profile", err)
			return
		}
		s.writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
	default:
		s.methodNotAllowed(w, http.MethodGet, http.MethodPatch, http.MethodDelete)
	}
}

// ---- alerts ----

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	f, ok := s.parseFilter(w, r, 20, 200)
	if !ok {
		return
	}
	rows, total, err := s.db.ListAlerts(f, r.URL.Query().Get("open") == "1")
	if err != nil {
		s.internalError(w, "Database query failed", err)
		return
	}
	w.Header().Set("X-Total-Count", strconv.Itoa(total))
	s.writeJSON(w, http.StatusOK, rows)
}

// handleAlertItem serves POST /api/v1/alerts/ack (all) and /api/v1/alerts/{id}/ack.
func (s *Server) handleAlertItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.methodNotAllowed(w, http.MethodPost)
		return
	}
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/alerts/"), "/")
	parts := strings.Split(rest, "/")
	id := 0
	switch {
	case len(parts) == 1 && parts[0] == "ack":
	case len(parts) == 2 && parts[1] == "ack":
		n, err := strconv.Atoi(parts[0])
		if err != nil || n < 1 {
			s.writeError(w, http.StatusBadRequest, "Invalid alert id")
			return
		}
		id = n
	default:
		s.writeError(w, http.StatusNotFound, "Unknown API endpoint")
		return
	}
	n, err := s.db.AcknowledgeAlert(id)
	if err == database.ErrNotFound {
		s.writeError(w, http.StatusNotFound, "Alert not found")
		return
	} else if err != nil {
		s.internalError(w, "Failed to acknowledge alert", err)
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]interface{}{"acknowledged": n})
}
