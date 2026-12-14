package api

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"dns-sentinel/internal/logger"
	"dns-sentinel/internal/pcap"
)

func cleanFilename(name string) string {
	name = filepath.Base(strings.ReplaceAll(name, `\`, "/"))
	var b strings.Builder
	for _, c := range name {
		if c >= 32 && c != 127 {
			b.WriteRune(c)
		}
	}
	out := b.String()
	if len(out) > 100 {
		out = out[:100]
	}
	if out == "" || out == "." || out == ".." || out == "/" {
		return "capture.pcap"
	}
	return out
}

// handlePcapUpload streams an uploaded classic PCAP to a private temp file,
// runs the Rust worker on it and stores the events for browsing and export.
// The response keeps the 0.5.x summary keys and adds the new "analysis" object.
func (s *Server) handlePcapUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	if s.pcapStore == nil {
		s.writeError(w, http.StatusServiceUnavailable, "PCAP result storage is unavailable")
		return
	}
	if !pcap.WorkerAvailable(s.workerPath) {
		s.writeError(w, http.StatusServiceUnavailable, "The PCAP worker is not installed. Build it with 'make build-rust'.")
		return
	}
	select {
	case s.analysisSem <- struct{}{}:
		defer func() { <-s.analysisSem }()
	default:
		s.writeError(w, http.StatusTooManyRequests, "Another PCAP analysis is already running; try again when it finishes")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxPcapBytes+(1<<20))
	mr, err := r.MultipartReader()
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "Expected a multipart/form-data upload with a 'file' field")
		return
	}

	var part io.Reader
	var origName string
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			s.uploadError(w, err)
			return
		}
		if p.FormName() == "file" && p.FileName() != "" {
			part, origName = p, p.FileName()
			break
		}
		io.Copy(io.Discard, io.LimitReader(p, 1<<16))
	}
	if part == nil {
		s.writeError(w, http.StatusBadRequest, "Missing or invalid 'file' in multipart form")
		return
	}

	tmp, err := os.CreateTemp(s.pcapStore.Dir(), "upload-*.tmp")
	if err != nil {
		s.internalError(w, "Failed to save uploaded file", err)
		return
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	br := bufio.NewReaderSize(part, 64*1024)
	head, _ := br.Peek(4)
	if len(head) == 0 {
		tmp.Close()
		s.writeError(w, http.StatusBadRequest, "The uploaded file is empty")
		return
	}
	if pcap.IsPCAPNG(head) {
		tmp.Close()
		s.writeError(w, http.StatusUnsupportedMediaType, "pcapng files are not supported. Convert with: editcap -F pcap in.pcapng out.pcap")
		return
	}
	if !pcap.IsClassicPCAP(head) {
		tmp.Close()
		s.writeError(w, http.StatusUnsupportedMediaType, "Not a classic PCAP file (unrecognised magic number)")
		return
	}

	n, err := io.Copy(tmp, io.LimitReader(br, maxPcapBytes+1))
	cerr := tmp.Close()
	if err != nil {
		s.uploadError(w, err)
		return
	}
	if cerr != nil {
		s.internalError(w, "Failed to save uploaded file", cerr)
		return
	}
	if n > maxPcapBytes {
		s.writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("File exceeds the %d MB upload limit", maxPcapBytes>>20))
		return
	}

	id := s.pcapStore.NewID()
	res, err := pcap.AnalyzeToFile(tmpPath, s.workerPath, s.pcapStore.EventsPath(id))
	if err != nil {
		msg := strings.ReplaceAll(err.Error(), tmpPath, "the uploaded file")
		logger.Warn("PCAP analysis failed: %s", msg)
		s.pcapStore.Delete(id)
		status := http.StatusUnprocessableEntity
		if strings.Contains(msg, "timed out") || strings.Contains(msg, "Rust worker") && !strings.Contains(msg, "PCAP analysis failed") {
			status = http.StatusInternalServerError
		}
		s.writeError(w, status, msg)
		return
	}

	meta := &pcap.Meta{
		ID:           id,
		File:         cleanFilename(origName),
		SizeBytes:    n,
		CreatedAt:    time.Now().UTC().Format(time.RFC3339),
		PacketsSeen:  res.Summary.PacketsSeen,
		DNSMessages:  res.Summary.DnsMessages,
		ParseErrors:  res.Summary.ParseErrors,
		StoredEvents: res.StoredEvents,
		Trimmed:      res.EventsTrimmed,
	}
	if err := s.pcapStore.ComputeStats(meta); err != nil {
		s.pcapStore.Delete(id)
		s.internalError(w, "Failed to summarise analysis", err)
		return
	}
	if err := s.pcapStore.SaveMeta(meta); err != nil {
		s.pcapStore.Delete(id)
		s.internalError(w, "Failed to store analysis", err)
		return
	}
	go s.pcapStore.Cleanup(10, 24*time.Hour)

	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		// 0.5.x-compatible summary keys (File is the uploaded name, never a server path).
		"File":        meta.File,
		"PacketsSeen": meta.PacketsSeen,
		"DnsMessages": meta.DNSMessages,
		"ParseErrors": meta.ParseErrors,
		"Events":      nil,
		"FatalError":  nil,
		"analysis":    meta,
	})
}

func (s *Server) uploadError(w http.ResponseWriter, err error) {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		s.writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("File exceeds the %d MB upload limit", maxPcapBytes>>20))
		return
	}
	logger.Warn("Upload failed: %v", err)
	s.writeError(w, http.StatusBadRequest, "The upload could not be read")
}

func (s *Server) handlePcapList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.methodNotAllowed(w, http.MethodGet)
		return
	}
	if s.pcapStore == nil {
		s.writeJSON(w, http.StatusOK, []interface{}{})
		return
	}
	s.writeJSON(w, http.StatusOK, s.pcapStore.List())
}

func (s *Server) handlePcapItem(w http.ResponseWriter, r *http.Request) {
	if s.pcapStore == nil {
		s.writeError(w, http.StatusServiceUnavailable, "PCAP result storage is unavailable")
		return
	}
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/pcap/analyses/"), "/")
	parts := strings.Split(rest, "/")
	id := parts[0]
	meta, err := s.pcapStore.Meta(id)
	if err != nil {
		s.writeError(w, http.StatusNotFound, "Analysis not found or expired")
		return
	}

	q := r.URL.Query()
	filter := pcap.EventFilter{
		Q:         strings.TrimSpace(q.Get("q")),
		Event:     q.Get("event"),
		Qtype:     strings.TrimSpace(q.Get("qtype")),
		Rcode:     strings.TrimSpace(q.Get("rcode")),
		Transport: strings.TrimSpace(q.Get("transport")),
		Offset:    qInt(r, "offset", 0, 0, 1<<30),
		Limit:     qInt(r, "limit", 100, 1, 1000),
	}
	switch filter.Event {
	case "", "dns_query", "dns_response", "dns_message", "parse_error":
	default:
		s.writeError(w, http.StatusBadRequest, "Unknown event filter")
		return
	}

	switch {
	case len(parts) == 1 && r.Method == http.MethodGet:
		s.writeJSON(w, http.StatusOK, meta)
	case len(parts) == 1 && r.Method == http.MethodDelete:
		s.pcapStore.Delete(id)
		s.writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
	case len(parts) == 2 && parts[1] == "events" && r.Method == http.MethodGet:
		events, total, err := s.pcapStore.Query(id, filter)
		if err != nil {
			s.writeError(w, http.StatusNotFound, "Analysis not found or expired")
			return
		}
		s.writeJSON(w, http.StatusOK, map[string]interface{}{
			"items": events, "total": total, "limit": filter.Limit, "offset": filter.Offset,
		})
	case len(parts) == 2 && parts[1] == "export" && r.Method == http.MethodGet:
		format := strings.ToLower(q.Get("format"))
		if format == "" {
			format = "json"
		}
		ctype := "application/json"
		if format == "csv" {
			ctype = "text/csv; charset=utf-8"
		} else if format != "json" {
			s.writeError(w, http.StatusBadRequest, "format must be json or csv")
			return
		}
		filter.Limit, filter.Offset = 0, 0
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="dns-sentinel-pcap-%s.%s"`, id, format))
		if err := s.pcapStore.Export(id, format, filter, w); err != nil {
			logger.Warn("PCAP export failed: %v", err)
		}
	default:
		s.methodNotAllowed(w, http.MethodGet, http.MethodDelete)
	}
}
