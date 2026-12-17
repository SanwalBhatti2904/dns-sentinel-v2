package api

import (
	"bytes"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"dns-sentinel/internal/database"
	"dns-sentinel/internal/dns"
	"dns-sentinel/internal/investigate"
	"dns-sentinel/internal/monitoring"
	"dns-sentinel/internal/report"
)

var defaultInvestigationTypes = []string{"A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA"}

// normalizeTypes validates, upper-cases and de-duplicates record types.
func normalizeTypes(in []string) ([]string, error) {
	seen := map[string]bool{}
	out := []string{}
	for _, t := range in {
		t = strings.ToUpper(strings.TrimSpace(t))
		if t == "" || seen[t] {
			continue
		}
		if _, err := dns.TypeFromString(t); err != nil {
			return nil, fmt.Errorf("unsupported record type %q", t)
		}
		seen[t] = true
		out = append(out, t)
	}
	if len(out) > len(dns.SupportedTypes) {
		return nil, fmt.Errorf("too many record types")
	}
	return out, nil
}

type lookupRequest struct {
	Domain   string   `json:"domain"`
	Types    []string `json:"types"`
	Resolver string   `json:"resolver"`
	Save     bool     `json:"save"`
}

func (s *Server) handleLookup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.methodNotAllowed(w, http.MethodPost)
		return
	}
	var req lookupRequest
	if !s.decodeJSON(w, r, &req) {
		return
	}
	types, err := normalizeTypes(req.Types)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(types) == 0 {
		s.writeError(w, http.StatusBadRequest, "Select at least one record type")
		return
	}
	// PTR may be given an IP address; every other type needs a host name.
	name := req.Domain
	if len(types) == 1 && types[0] == "PTR" {
		if name, err = dns.NormalizeQueryName(req.Domain, "PTR"); err != nil {
			s.writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else if name, err = dns.ValidateDomain(req.Domain); err != nil {
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	p, err := s.resolveParams(req.Resolver)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "resolver: "+err.Error())
		return
	}
	release, ok := s.acquireDNS(r)
	if !ok {
		s.writeError(w, http.StatusServiceUnavailable, "Server is busy; try again shortly")
		return
	}
	defer release()

	if req.Save {
		inv, err := investigate.Run(s.db, investigate.Options{
			Domain: name, RecordTypes: types, Resolver: p.Resolver, Timeout: p.Timeout, Retries: p.Retries, Source: "api",
		})
		if err != nil {
			s.internalError(w, "Failed to run investigation", err)
			return
		}
		s.writeJSON(w, http.StatusOK, map[string]interface{}{
			"domain": name, "resolver": p.Resolver, "results": inv.Records, "investigation_id": inv.ID,
		})
		return
	}
	sets := investigate.Lookup(s.db, name, types, p.Resolver, p.Timeout, p.Retries, "api")
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"domain": name, "resolver": p.Resolver, "results": sets, "investigation_id": nil,
	})
}

type propagationRequest struct {
	Domain    string   `json:"domain"`
	Type      string   `json:"type"`
	Resolvers []string `json:"resolvers"`
}

func (s *Server) handlePropagation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.methodNotAllowed(w, http.MethodPost)
		return
	}
	var req propagationRequest
	if !s.decodeJSON(w, r, &req) {
		return
	}
	name, err := dns.ValidateDomain(req.Domain)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	qtype := strings.ToUpper(strings.TrimSpace(req.Type))
	if qtype == "" {
		qtype = "A"
	}
	if _, err := dns.TypeFromString(qtype); err != nil {
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var resolvers []string
	if len(req.Resolvers) == 0 {
		resolvers = s.propagationResolvers()
	} else {
		seen := map[string]bool{}
		for _, in := range req.Resolvers {
			v, err := dns.ValidateResolver(in)
			if err != nil {
				s.writeError(w, http.StatusBadRequest, "resolver "+strconv.Quote(in)+": "+err.Error())
				return
			}
			if !seen[v] {
				seen[v] = true
				resolvers = append(resolvers, v)
			}
		}
	}
	if len(resolvers) < 2 || len(resolvers) > 8 {
		s.writeError(w, http.StatusBadRequest, "Propagation comparison needs between 2 and 8 distinct resolvers")
		return
	}
	p, _ := s.resolveParams("")
	release, ok := s.acquireDNS(r)
	if !ok {
		s.writeError(w, http.StatusServiceUnavailable, "Server is busy; try again shortly")
		return
	}
	defer release()
	s.writeJSON(w, http.StatusOK, dns.Compare(name, qtype, resolvers, p.Timeout, p.Retries, 8))
}

type securityRequest struct {
	Domain       string `json:"domain"`
	DKIMSelector string `json:"dkim_selector"`
	Resolver     string `json:"resolver"`
}

func validSelector(sel string) error {
	if len(sel) > 63 {
		return fmt.Errorf("DKIM selector is too long")
	}
	for _, c := range sel {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
			return fmt.Errorf("DKIM selector may only contain letters, digits, '-', '_' and '.'")
		}
	}
	return nil
}

func (s *Server) handleSecurityAnalyze(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.methodNotAllowed(w, http.MethodPost)
		return
	}
	var req securityRequest
	if !s.decodeJSON(w, r, &req) {
		return
	}
	name, err := dns.ValidateDomain(req.Domain)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sel := strings.TrimSpace(req.DKIMSelector)
	if err := validSelector(sel); err != nil {
		s.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	p, err := s.resolveParams(req.Resolver)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "resolver: "+err.Error())
		return
	}
	release, ok := s.acquireDNS(r)
	if !ok {
		s.writeError(w, http.StatusServiceUnavailable, "Server is busy; try again shortly")
		return
	}
	defer release()
	inv, err := investigate.Run(s.db, investigate.Options{
		Domain: name, DKIMSelector: sel, Resolver: p.Resolver, IncludeSecurity: true,
		Timeout: p.Timeout, Retries: p.Retries, Source: "api",
	})
	if err != nil {
		s.internalError(w, "Failed to run security analysis", err)
		return
	}
	s.writeJSON(w, http.StatusOK, inv)
}

type investigationRequest struct {
	Domain          string   `json:"domain"`
	Types           []string `json:"types"`
	DKIMSelector    string   `json:"dkim_selector"`
	Resolver        string   `json:"resolver"`
	IncludeSecurity *bool    `json:"include_security"`
}

func (s *Server) handleInvestigations(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		f, ok := s.parseFilter(w, r, 25, 200)
		if !ok {
			return
		}
		items, total, err := s.db.ListInvestigations(f)
		if err != nil {
			s.internalError(w, "Failed to list investigations", err)
			return
		}
		s.writeJSON(w, http.StatusOK, listResponse{Items: items, Total: total, Limit: f.Limit, Offset: f.Offset})
	case http.MethodPost:
		var req investigationRequest
		if !s.decodeJSON(w, r, &req) {
			return
		}
		name, err := dns.ValidateDomain(req.Domain)
		if err != nil {
			s.writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		types := req.Types
		if types == nil {
			types = defaultInvestigationTypes
		}
		if types, err = normalizeTypes(types); err != nil {
			s.writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		sel := strings.TrimSpace(req.DKIMSelector)
		if err := validSelector(sel); err != nil {
			s.writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		withSec := req.IncludeSecurity == nil || *req.IncludeSecurity
		if len(types) == 0 && !withSec {
			s.writeError(w, http.StatusBadRequest, "Select at least one record type or enable the security analysis")
			return
		}
		p, err := s.resolveParams(req.Resolver)
		if err != nil {
			s.writeError(w, http.StatusBadRequest, "resolver: "+err.Error())
			return
		}
		release, ok := s.acquireDNS(r)
		if !ok {
			s.writeError(w, http.StatusServiceUnavailable, "Server is busy; try again shortly")
			return
		}
		defer release()
		inv, err := investigate.Run(s.db, investigate.Options{
			Domain: name, RecordTypes: types, DKIMSelector: sel, Resolver: p.Resolver, IncludeSecurity: withSec,
			Timeout: p.Timeout, Retries: p.Retries, Source: "api",
		})
		if err != nil {
			s.internalError(w, "Failed to run investigation", err)
			return
		}
		w.Header().Set("Location", "/api/v1/investigations/"+strconv.Itoa(inv.ID))
		s.writeJSON(w, http.StatusCreated, inv)
	default:
		s.methodNotAllowed(w, http.MethodGet, http.MethodPost)
	}
}

func (s *Server) handleInvestigationItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/investigations/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	id, err := strconv.Atoi(parts[0])
	if err != nil || id < 1 {
		s.writeError(w, http.StatusBadRequest, "Invalid investigation id")
		return
	}
	if len(parts) == 2 && parts[1] == "export" {
		s.exportInvestigation(w, r, id)
		return
	}
	if len(parts) != 1 {
		s.writeError(w, http.StatusNotFound, "Unknown API endpoint")
		return
	}
	switch r.Method {
	case http.MethodGet:
		inv, err := s.db.GetInvestigation(id)
		if err == database.ErrNotFound {
			s.writeError(w, http.StatusNotFound, "Investigation not found")
			return
		} else if err != nil {
			s.internalError(w, "Failed to load investigation", err)
			return
		}
		s.writeJSON(w, http.StatusOK, inv)
	case http.MethodDelete:
		if err := s.db.DeleteInvestigation(id); err == database.ErrNotFound {
			s.writeError(w, http.StatusNotFound, "Investigation not found")
			return
		} else if err != nil {
			s.internalError(w, "Failed to delete investigation", err)
			return
		}
		s.writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
	case http.MethodPatch, http.MethodPut:
		var req struct {
			Tags  *[]string `json:"tags"`
			Notes *string   `json:"notes"`
		}
		if !s.decodeJSON(w, r, &req) {
			return
		}
		if req.Tags != nil {
			if err := s.db.SetTags(id, *req.Tags); err == database.ErrNotFound {
				s.writeError(w, http.StatusNotFound, "Investigation not found")
				return
			} else if err != nil {
				s.writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		if req.Notes != nil {
			if err := s.db.SetNotes(id, *req.Notes); err == database.ErrNotFound {
				s.writeError(w, http.StatusNotFound, "Investigation not found")
				return
			} else if err != nil {
				s.writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		inv, err := s.db.GetInvestigation(id)
		if err != nil {
			s.internalError(w, "Failed to load investigation", err)
			return
		}
		s.writeJSON(w, http.StatusOK, inv)
	default:
		s.methodNotAllowed(w, http.MethodGet, http.MethodPatch, http.MethodDelete)
	}
}

func (s *Server) exportInvestigation(w http.ResponseWriter, r *http.Request, id int) {
	if r.Method != http.MethodGet {
		s.methodNotAllowed(w, http.MethodGet)
		return
	}
	format := strings.ToLower(r.URL.Query().Get("format"))
	if format == "" {
		format = "json"
	}
	inv, err := s.db.GetInvestigation(id)
	if err == database.ErrNotFound {
		s.writeError(w, http.StatusNotFound, "Investigation not found")
		return
	} else if err != nil {
		s.internalError(w, "Failed to load investigation", err)
		return
	}
	rep := report.Build(inv, s.version)
	base := fmt.Sprintf("dns-sentinel-%s-%d", safeFilePart(inv.Domain), inv.ID)
	var buf bytes.Buffer
	var ctype, ext string
	switch format {
	case "json":
		ctype, ext = "application/json", "json"
		err = report.WriteJSON(&buf, rep)
	case "csv":
		ctype, ext = "text/csv; charset=utf-8", "csv"
		err = report.WriteCSV(&buf, rep)
	case "html":
		ctype, ext = "text/html; charset=utf-8", "html"
		err = report.WriteHTML(&buf, rep)
	default:
		s.writeError(w, http.StatusBadRequest, "format must be json, csv or html")
		return
	}
	if err != nil {
		s.internalError(w, "Failed to build report", err)
		return
	}
	w.Header().Set("Content-Type", ctype)
	if format == "html" {
		// Standalone report: allow its inline stylesheet, forbid everything else.
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'")
	}
	if r.URL.Query().Get("inline") != "1" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.%s"`, base, ext))
	}
	w.Write(buf.Bytes())
}

func safeFilePart(s string) string {
	var b strings.Builder
	for _, c := range s {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' {
			b.WriteRune(c)
		} else {
			b.WriteRune('_')
		}
	}
	return b.String()
}

// ---- compare two investigations ----

type recordDiff struct {
	Type      string   `json:"type"`
	Added     []string `json:"added"`
	Removed   []string `json:"removed"`
	Unchanged int      `json:"unchanged"`
}

func recordKeys(sets []database.RecordSet) map[string]map[string]bool {
	m := map[string]map[string]bool{}
	for _, rs := range sets {
		if m[rs.Type] == nil {
			m[rs.Type] = map[string]bool{}
		}
		for _, a := range rs.Answers {
			if dns.IsDNSSECMetadata(a.Type, rs.Type) {
				continue // per-query signatures are not zone changes
			}
			// TTL is excluded: it varies with caching and is not a zone change.
			m[rs.Type][a.Name+" "+a.Value] = true
		}
	}
	return m
}

func (s *Server) handleCompare(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.methodNotAllowed(w, http.MethodGet)
		return
	}
	a, errA := strconv.Atoi(r.URL.Query().Get("a"))
	b, errB := strconv.Atoi(r.URL.Query().Get("b"))
	if errA != nil || errB != nil || a < 1 || b < 1 {
		s.writeError(w, http.StatusBadRequest, "Provide investigation ids as ?a=<id>&b=<id>")
		return
	}
	ia, err := s.db.GetInvestigation(a)
	if err == database.ErrNotFound {
		s.writeError(w, http.StatusNotFound, fmt.Sprintf("Investigation %d not found", a))
		return
	} else if err != nil {
		s.internalError(w, "Failed to load investigation", err)
		return
	}
	ib, err := s.db.GetInvestigation(b)
	if err == database.ErrNotFound {
		s.writeError(w, http.StatusNotFound, fmt.Sprintf("Investigation %d not found", b))
		return
	} else if err != nil {
		s.internalError(w, "Failed to load investigation", err)
		return
	}

	ka, kb := recordKeys(ia.Records), recordKeys(ib.Records)
	types := map[string]bool{}
	for t := range ka {
		types[t] = true
	}
	for t := range kb {
		types[t] = true
	}
	var order []string
	for t := range types {
		order = append(order, t)
	}
	sort.Strings(order)
	diffs := []recordDiff{}
	for _, t := range order {
		_, inA := ka[t]
		_, inB := kb[t]
		if !inA || !inB {
			continue // only compare types present in both runs
		}
		d := recordDiff{Type: t, Added: []string{}, Removed: []string{}}
		for k := range kb[t] {
			if ka[t][k] {
				d.Unchanged++
			} else {
				d.Added = append(d.Added, k)
			}
		}
		for k := range ka[t] {
			if !kb[t][k] {
				d.Removed = append(d.Removed, k)
			}
		}
		sort.Strings(d.Added)
		sort.Strings(d.Removed)
		diffs = append(diffs, d)
	}

	fa, fb := map[string]bool{}, map[string]bool{}
	for _, f := range ia.Findings {
		fa[f.Severity+"|"+f.Category+"|"+f.Description] = true
	}
	for _, f := range ib.Findings {
		fb[f.Severity+"|"+f.Category+"|"+f.Description] = true
	}
	newF, resolved := []string{}, []string{}
	for k := range fb {
		if !fa[k] {
			newF = append(newF, k)
		}
	}
	for k := range fa {
		if !fb[k] {
			resolved = append(resolved, k)
		}
	}
	sort.Strings(newF)
	sort.Strings(resolved)

	var delta *int
	if ia.Score != nil && ib.Score != nil {
		d := *ib.Score - *ia.Score
		delta = &d
	}
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"a":                 summaryOf(ia),
		"b":                 summaryOf(ib),
		"same_domain":       ia.Domain == ib.Domain,
		"records":           diffs,
		"findings_new":      newF,
		"findings_resolved": resolved,
		"score_delta":       delta,
		"note":              "Record types are compared only when both investigations queried them. TTL differences are ignored.",
	})
}

func summaryOf(i *database.Investigation) map[string]interface{} {
	return map[string]interface{}{
		"id": i.ID, "domain": i.Domain, "created_at": i.CreatedAt, "resolver": i.Resolver,
		"score": i.Score, "grade": i.Grade,
	}
}

// ---- findings ----

func (s *Server) handleFindings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.methodNotAllowed(w, http.MethodGet)
		return
	}
	f, ok := s.parseFilter(w, r, 25, 500)
	if !ok {
		return
	}
	items, total, err := s.db.ListFindings(f)
	if err != nil {
		s.internalError(w, "Failed to list findings", err)
		return
	}
	s.writeJSON(w, http.StatusOK, listResponse{Items: items, Total: total, Limit: f.Limit, Offset: f.Offset})
}

func (s *Server) handleFindingsExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.methodNotAllowed(w, http.MethodGet)
		return
	}
	f, ok := s.parseFilter(w, r, 500, 500)
	if !ok {
		return
	}
	f.Limit, f.Offset = 500, 0
	var all []*database.FindingRow
	for {
		items, total, err := s.db.ListFindings(f)
		if err != nil {
			s.internalError(w, "Failed to export findings", err)
			return
		}
		all = append(all, items...)
		f.Offset += len(items)
		if len(items) == 0 || f.Offset >= total || len(all) >= 50000 {
			break
		}
	}
	format := strings.ToLower(r.URL.Query().Get("format"))
	switch format {
	case "csv":
		rows := make([][]string, 0, len(all))
		for _, x := range all {
			rows = append(rows, []string{x.CreatedAt, x.Domain, x.Severity, x.Category, x.Description, x.Evidence, x.Remediation, strconv.Itoa(x.InvestigationID)})
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="dns-sentinel-findings.csv"`)
		report.WriteTable(w, []string{"created_at", "domain", "severity", "category", "description", "evidence", "remediation", "investigation_id"}, rows)
	case "json", "":
		w.Header().Set("Content-Disposition", `attachment; filename="dns-sentinel-findings.json"`)
		s.writeJSON(w, http.StatusOK, all)
	default:
		s.writeError(w, http.StatusBadRequest, "format must be json or csv")
	}
}

// ---- timeline ----

type timelineItem struct {
	Time   string `json:"time"`
	Kind   string `json:"kind"`
	Domain string `json:"domain"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Ref    int    `json:"ref"`
}

func (s *Server) handleTimeline(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.methodNotAllowed(w, http.MethodGet)
		return
	}
	f, ok := s.parseFilter(w, r, 100, 200)
	if !ok {
		return
	}
	if f.Domain == "" {
		s.writeError(w, http.StatusBadRequest, "domain is required for a timeline")
		return
	}
	changes, _, err := s.db.ListChanges(f)
	if err != nil {
		s.internalError(w, "Failed to load changes", err)
		return
	}
	invs, _, err := s.db.ListInvestigations(f)
	if err != nil {
		s.internalError(w, "Failed to load investigations", err)
		return
	}
	items := []timelineItem{}
	for _, c := range changes {
		items = append(items, timelineItem{c.DetectedAt, "change", c.Domain, c.ChangeType + " " + c.Type, summarizeChange(c.Old, c.New), c.ID})
	}
	for _, i := range invs {
		t := fmt.Sprintf("Investigation (%s)", i.Kind)
		d := fmt.Sprintf("%d critical, %d warning", i.Critical, i.Warning)
		if i.Score != nil {
			d += fmt.Sprintf(" · score %d (%s)", *i.Score, i.Grade)
		}
		items = append(items, timelineItem{i.CreatedAt, "investigation", i.Domain, t, d, i.ID})
	}
	sort.Slice(items, func(a, b int) bool { return items[a].Time > items[b].Time })
	s.writeJSON(w, http.StatusOK, items)
}

func summarizeChange(oldRec, newRec string) string {
	o := splitRR(oldRec)
	n := splitRR(newRec)
	om, nm := map[string]bool{}, map[string]bool{}
	for _, x := range o {
		om[monitoring.NormalizeRR(x)] = true
	}
	for _, x := range n {
		nm[monitoring.NormalizeRR(x)] = true
	}
	var parts []string
	for _, x := range n {
		if k := monitoring.NormalizeRR(x); !om[k] && !isSignature(k) {
			parts = append(parts, "+ "+k)
		}
	}
	for _, x := range o {
		if k := monitoring.NormalizeRR(x); !nm[k] && !isSignature(k) {
			parts = append(parts, "- "+k)
		}
	}
	if len(parts) > 6 {
		parts = append(parts[:6], fmt.Sprintf("… and %d more", len(parts)-6))
	}
	return strings.Join(parts, "\n")
}

func splitRR(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, " | ")
}

// isSignature reports DNSSEC signature/denial records in a normalised record
// ("name IN TYPE rdata") so change summaries show data changes only.
func isSignature(norm string) bool {
	f := strings.Fields(norm)
	return len(f) >= 3 && dns.IsDNSSECMetadata(f[2], "")
}
