// Package notify delivers alert notifications to an operator-configured webhook.
package notify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"dns-sentinel/internal/database"
	"dns-sentinel/internal/logger"
)

const (
	KeyEnabled     = "webhook_enabled"
	KeyURL         = "webhook_url"
	KeyMinSeverity = "webhook_min_severity"
)

var severityRank = map[string]int{"INFO": 1, "WARNING": 2, "CRITICAL": 3}

type Payload struct {
	Source    string `json:"source"`
	Domain    string `json:"domain"`
	Severity  string `json:"severity"`
	Message   string `json:"message"`
	Timestamp string `json:"timestamp"`
}

type Notifier struct {
	db     *database.DB
	client *http.Client
	sem    chan struct{}
}

func New(db *database.DB) *Notifier {
	return &Notifier{
		db:     db,
		client: &http.Client{Timeout: 5 * time.Second},
		sem:    make(chan struct{}, 2), // never more than two deliveries in flight
	}
}

// ValidateURL accepts only absolute http(s) URLs without embedded credentials.
func ValidateURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("webhook URL must be an absolute http:// or https:// URL")
	}
	if u.User != nil {
		return fmt.Errorf("webhook URL must not contain credentials")
	}
	return nil
}

// Notify sends the alert asynchronously when notifications are enabled and the
// severity meets the configured minimum. It never blocks the caller.
func (n *Notifier) Notify(domain, message, severity string) {
	if n.db.GetSetting(KeyEnabled, "0") != "1" {
		return
	}
	target := n.db.GetSetting(KeyURL, "")
	if ValidateURL(target) != nil {
		return
	}
	min := severityRank[strings.ToUpper(n.db.GetSetting(KeyMinSeverity, "WARNING"))]
	if min == 0 {
		min = severityRank["WARNING"]
	}
	if severityRank[strings.ToUpper(severity)] < min {
		return
	}
	p := Payload{Source: "dns-sentinel", Domain: domain, Severity: severity, Message: message, Timestamp: time.Now().UTC().Format(time.RFC3339)}
	select {
	case n.sem <- struct{}{}:
		go func() {
			defer func() { <-n.sem }()
			if err := n.post(target, p); err != nil {
				logger.Warn("Webhook delivery failed: %v", err)
			}
		}()
	default:
		logger.Warn("Webhook delivery skipped: too many deliveries in flight")
	}
}

// SendTest delivers a test payload synchronously and reports the result.
func (n *Notifier) SendTest(target string) error {
	if err := ValidateURL(target); err != nil {
		return err
	}
	return n.post(target, Payload{
		Source: "dns-sentinel", Domain: "example.test", Severity: "INFO",
		Message: "DNS Sentinel webhook test", Timestamp: time.Now().UTC().Format(time.RFC3339),
	})
}

func (n *Notifier) post(target string, p Payload) error {
	body, _ := json.Marshal(p)
	req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "dns-sentinel")
	resp, err := n.client.Do(req)
	if err != nil {
		return fmt.Errorf("request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}
