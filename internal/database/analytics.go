package database

import (
	"database/sql"
	"sort"
	"time"
)

type Stats struct {
	// Legacy fields (0.5.x API).
	TotalDomains   int `json:"total_domains"`
	TotalScans     int `json:"total_scans"`
	ActiveMonitors int `json:"active_monitors"`
	TotalAlerts    int `json:"total_alerts"`
	// Dashboard fields.
	MonitoredDomains int      `json:"monitored_domains"`
	Investigations   int      `json:"investigations"`
	NewResults7d     int      `json:"new_results_7d"`
	AvgRisk          *float64 `json:"avg_risk"`
	AvgRiskDomains   int      `json:"avg_risk_domains"`
	MonthlyLookups   int      `json:"monthly_lookups"`
	PrevMonthLookups int      `json:"previous_monthly_lookups"`
	ActiveAlerts     int      `json:"active_alerts"`
	TotalFindings    int      `json:"total_findings"`
	TotalChanges     int      `json:"total_changes"`
	SchemaVersion    int      `json:"schema_version"`
}

func (d *DB) count(q string, args ...interface{}) int {
	var n int
	if err := d.QueryRow(q, args...).Scan(&n); err != nil {
		return 0
	}
	return n
}

func (d *DB) Stats() Stats {
	var s Stats
	s.TotalDomains = d.count(`SELECT COUNT(*) FROM domains`)
	s.TotalScans = d.count(`SELECT COUNT(*) FROM scan_history`)
	s.ActiveMonitors = d.count(`SELECT COUNT(*) FROM monitoring_profiles WHERE is_active = 1`)
	s.TotalAlerts = d.count(`SELECT COUNT(*) FROM alerts`)
	s.MonitoredDomains = d.count(`SELECT COUNT(DISTINCT lower(domain)) FROM monitoring_profiles`)
	s.Investigations = d.count(`SELECT COUNT(*) FROM investigations`)
	s.NewResults7d = d.count(`SELECT COUNT(*) FROM investigations WHERE created_at >= ?`, daysAgo(7))
	s.MonthlyLookups = d.count(`SELECT COUNT(*) FROM scan_history WHERE scanned_at >= ?`, daysAgo(30))
	s.PrevMonthLookups = d.count(`SELECT COUNT(*) FROM scan_history WHERE scanned_at >= ? AND scanned_at < ?`, daysAgo(60), daysAgo(30))
	s.ActiveAlerts = d.count(`SELECT COUNT(*) FROM alerts WHERE acknowledged = 0`)
	s.TotalFindings = d.count(`SELECT COUNT(*) FROM security_findings`)
	s.TotalChanges = d.count(`SELECT COUNT(*) FROM change_history`)
	s.SchemaVersion = d.SchemaVersion()

	var avg sql.NullFloat64
	var n int
	d.QueryRow(`SELECT AVG((100 - score) / 10.0), COUNT(*) FROM investigations i
		WHERE score IS NOT NULL AND id = (SELECT MAX(id) FROM investigations WHERE domain = i.domain AND score IS NOT NULL)`).Scan(&avg, &n)
	if avg.Valid && n > 0 {
		v := round1(avg.Float64)
		s.AvgRisk = &v
		s.AvgRiskDomains = n
	}
	return s
}

func round1(v float64) float64 {
	return float64(int(v*10+0.5)) / 10
}

type DayCount struct {
	Date string `json:"date"`
	A    int    `json:"a"`
	B    int    `json:"b"`
}

func dayRange(days int) []string {
	if days < 1 {
		days = 1
	}
	if days > 365 {
		days = 365
	}
	out := make([]string, 0, days)
	today := time.Now().UTC()
	for i := days - 1; i >= 0; i-- {
		out = append(out, today.AddDate(0, 0, -i).Format("2006-01-02"))
	}
	return out
}

func (d *DB) dailyCounts(q string, from string) (map[string]int, error) {
	rows, err := d.Query(q, from)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]int{}
	for rows.Next() {
		var day string
		var n int
		if err := rows.Scan(&day, &n); err != nil {
			return nil, err
		}
		m[day] = n
	}
	return m, rows.Err()
}

type ActivitySeries struct {
	Labels         []string `json:"labels"`
	Investigations []int    `json:"investigations"`
	Lookups        []int    `json:"lookups"`
}

func (d *DB) Activity(days int) (*ActivitySeries, error) {
	labels := dayRange(days)
	from := labels[0] + " 00:00:00"
	inv, err := d.dailyCounts(`SELECT date(created_at), COUNT(*) FROM investigations WHERE created_at >= ? GROUP BY 1`, from)
	if err != nil {
		return nil, err
	}
	look, err := d.dailyCounts(`SELECT date(scanned_at), COUNT(*) FROM scan_history WHERE scanned_at >= ? GROUP BY 1`, from)
	if err != nil {
		return nil, err
	}
	s := &ActivitySeries{Labels: labels, Investigations: []int{}, Lookups: []int{}}
	for _, l := range labels {
		s.Investigations = append(s.Investigations, inv[l])
		s.Lookups = append(s.Lookups, look[l])
	}
	return s, nil
}

type MonitoringSeries struct {
	Labels  []string `json:"labels"`
	Checks  []int    `json:"checks"`
	Changes []int    `json:"changes"`
}

func (d *DB) MonitoringActivity(days int) (*MonitoringSeries, error) {
	labels := dayRange(days)
	from := labels[0] + " 00:00:00"
	checks, err := d.dailyCounts(`SELECT date(scanned_at), COUNT(*) FROM scan_history WHERE source = 'monitor' AND scanned_at >= ? GROUP BY 1`, from)
	if err != nil {
		return nil, err
	}
	changes, err := d.dailyCounts(`SELECT date(detected_at), COUNT(*) FROM change_history WHERE detected_at >= ? GROUP BY 1`, from)
	if err != nil {
		return nil, err
	}
	s := &MonitoringSeries{Labels: labels, Checks: []int{}, Changes: []int{}}
	for _, l := range labels {
		s.Checks = append(s.Checks, checks[l])
		s.Changes = append(s.Changes, changes[l])
	}
	return s, nil
}

type RiskSeries struct {
	Domain string     `json:"domain"`
	Points []*float64 `json:"points"` // nil where no investigation happened that day
}

type RiskTrend struct {
	Labels []string     `json:"labels"`
	Series []RiskSeries `json:"series"`
}

// RiskTrend returns, for the domains with the highest latest risk, the average
// risk of the investigations run on each day (nil on days without data).
func (d *DB) RiskTrend(days, maxDomains int) (*RiskTrend, error) {
	labels := dayRange(days)
	from := labels[0] + " 00:00:00"

	rows, err := d.Query(`SELECT domain, date(created_at), AVG((100 - score) / 10.0)
		FROM investigations WHERE score IS NOT NULL AND created_at >= ? GROUP BY domain, date(created_at)`, from)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byDomain := map[string]map[string]float64{}
	for rows.Next() {
		var dom, day string
		var risk float64
		if err := rows.Scan(&dom, &day, &risk); err != nil {
			return nil, err
		}
		if byDomain[dom] == nil {
			byDomain[dom] = map[string]float64{}
		}
		byDomain[dom][day] = round1(risk)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	type dm struct {
		domain string
		peak   float64
	}
	var ranked []dm
	for dom, m := range byDomain {
		peak := 0.0
		for _, v := range m {
			if v > peak {
				peak = v
			}
		}
		ranked = append(ranked, dm{dom, peak})
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].peak != ranked[j].peak {
			return ranked[i].peak > ranked[j].peak
		}
		return ranked[i].domain < ranked[j].domain
	})
	if maxDomains > 0 && len(ranked) > maxDomains {
		ranked = ranked[:maxDomains]
	}

	t := &RiskTrend{Labels: labels, Series: []RiskSeries{}}
	for _, r := range ranked {
		s := RiskSeries{Domain: r.domain, Points: []*float64{}}
		for _, l := range labels {
			if v, ok := byDomain[r.domain][l]; ok {
				vv := v
				s.Points = append(s.Points, &vv)
			} else {
				s.Points = append(s.Points, nil)
			}
		}
		t.Series = append(t.Series, s)
	}
	return t, nil
}

type LabelCount struct {
	Label string `json:"label"`
	Count int    `json:"count"`
}

func (d *DB) RecordDistribution(days int) ([]LabelCount, error) {
	from := daysAgo(days)
	rows, err := d.Query(`SELECT query_type, COUNT(*) FROM scan_history WHERE scanned_at >= ? GROUP BY query_type ORDER BY COUNT(*) DESC, query_type`, from)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LabelCount{}
	for rows.Next() {
		var l LabelCount
		if err := rows.Scan(&l.Label, &l.Count); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// FindingsBySeverity counts findings from each domain's most recent investigation.
func (d *DB) FindingsBySeverity() ([]LabelCount, error) {
	rows, err := d.Query(`SELECT f.severity, COUNT(*) FROM security_findings f
		WHERE f.investigation_id = (SELECT MAX(id) FROM investigations WHERE domain = f.domain AND kind IN ('security','full'))
		GROUP BY f.severity`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]int{}
	for rows.Next() {
		var sev string
		var n int
		if err := rows.Scan(&sev, &n); err != nil {
			return nil, err
		}
		m[sev] = n
	}
	out := []LabelCount{}
	for _, s := range []string{"CRITICAL", "WARNING", "INFO", "UNKNOWN"} {
		out = append(out, LabelCount{Label: s, Count: m[s]})
	}
	return out, rows.Err()
}

type RiskDomain struct {
	Domain         string  `json:"domain"`
	LatestRisk     float64 `json:"latest_risk"`
	MaxRisk        float64 `json:"max_risk"`
	AvgRisk        float64 `json:"avg_risk"`
	Investigations int     `json:"investigations"`
	LatestID       int     `json:"latest_id"`
	LastAt         string  `json:"last_investigated"`
}

func (d *DB) HighRiskDomains(limit int) ([]RiskDomain, error) {
	rows, err := d.Query(`SELECT i.domain, (100 - i.score) / 10.0, i.id, i.created_at,
			(SELECT MAX((100 - score) / 10.0) FROM investigations WHERE domain = i.domain AND score IS NOT NULL),
			(SELECT AVG((100 - score) / 10.0) FROM investigations WHERE domain = i.domain AND score IS NOT NULL),
			(SELECT COUNT(*) FROM investigations WHERE domain = i.domain)
		FROM investigations i
		WHERE i.score IS NOT NULL AND i.id = (SELECT MAX(id) FROM investigations WHERE domain = i.domain AND score IS NOT NULL)
		ORDER BY 2 DESC, i.domain LIMIT ?`, clampLimit(limit, 5, 50))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RiskDomain{}
	for rows.Next() {
		var r RiskDomain
		var at sql.NullTime
		if err := rows.Scan(&r.Domain, &r.LatestRisk, &r.LatestID, &at, &r.MaxRisk, &r.AvgRisk, &r.Investigations); err != nil {
			return nil, err
		}
		r.LatestRisk, r.MaxRisk, r.AvgRisk = round1(r.LatestRisk), round1(r.MaxRisk), round1(r.AvgRisk)
		r.LastAt = iso(at)
		out = append(out, r)
	}
	return out, rows.Err()
}
