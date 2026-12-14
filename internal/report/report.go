// Package report renders investigations as JSON, CSV and standalone HTML.
package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"strings"
	"time"

	"dns-sentinel/internal/database"
	"dns-sentinel/internal/security"
)

type Recommendation struct {
	Severity string `json:"severity"`
	Category string `json:"category"`
	Action   string `json:"action"`
}

type Report struct {
	GeneratedAt     string                  `json:"generated_at"`
	Tool            string                  `json:"tool"`
	Investigation   *database.Investigation `json:"investigation"`
	Summary         string                  `json:"summary"`
	Recommendations []Recommendation        `json:"recommendations"`
	Methodology     map[string]interface{}  `json:"scoring_methodology"`
}

// Build assembles a report from a stored investigation. Everything in it is
// derived from the stored results; nothing is invented.
func Build(inv *database.Investigation, version string) *Report {
	r := &Report{
		GeneratedAt:     time.Now().UTC().Format(time.RFC3339),
		Tool:            "DNS Sentinel " + version,
		Investigation:   inv,
		Recommendations: []Recommendation{},
		Methodology:     security.Methodology(),
	}

	var parts []string
	records := 0
	for _, rs := range inv.Records {
		records += len(rs.Answers)
	}
	if len(inv.Records) > 0 {
		parts = append(parts, fmt.Sprintf("%d record type(s) queried via %s returned %d record(s).", len(inv.Records), inv.Resolver, records))
	}
	if inv.Kind == "lookup" {
		parts = append(parts, "No security analysis was run for this investigation.")
	} else {
		parts = append(parts, fmt.Sprintf("Security analysis produced %d critical, %d warning, %d informational and %d unverified finding(s).",
			inv.Critical, inv.Warning, inv.Info, inv.Unknown))
		if inv.Score != nil {
			s := fmt.Sprintf("Posture score %d/100 (grade %s), based on %d%% category coverage.", *inv.Score, inv.Grade, *inv.Coverage)
			if inv.Coverage != nil && *inv.Coverage < 100 {
				s += " Some checks could not be evaluated, so the score is partial."
			}
			parts = append(parts, s)
		} else {
			parts = append(parts, "No posture score is available because no category could be evaluated.")
		}
	}
	r.Summary = strings.Join(parts, " ")

	seen := map[string]bool{}
	for _, sev := range []string{"CRITICAL", "WARNING", "UNKNOWN"} {
		for _, f := range inv.Findings {
			if f.Severity != sev || f.Remediation == "" {
				continue
			}
			k := f.Category + "|" + f.Remediation
			if seen[k] {
				continue
			}
			seen[k] = true
			r.Recommendations = append(r.Recommendations, Recommendation{Severity: sev, Category: f.Category, Action: f.Remediation})
		}
	}
	return r
}

func WriteJSON(w io.Writer, r *Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// CSVSafe neutralises spreadsheet formula injection in untrusted cell values.
func CSVSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func WriteCSV(w io.Writer, r *Report) error {
	cw := csv.NewWriter(w)
	inv := r.Investigation
	cw.Write([]string{"section", "domain", "investigated_at", "resolver", "type_or_category", "severity", "name", "ttl", "value_or_description", "evidence", "remediation"})
	for _, rs := range inv.Records {
		if len(rs.Answers) == 0 {
			status := rs.Rcode
			if rs.Error != "" {
				status = "error: " + rs.Error
			}
			cw.Write([]string{"record", inv.Domain, inv.CreatedAt, inv.Resolver, rs.Type, "", "", "", CSVSafe("(no records) " + status), "", ""})
			continue
		}
		for _, a := range rs.Answers {
			cw.Write([]string{"record", inv.Domain, inv.CreatedAt, inv.Resolver, a.Type, "", CSVSafe(a.Name), fmt.Sprint(a.TTL), CSVSafe(a.Value), "", ""})
		}
	}
	for _, f := range inv.Findings {
		cw.Write([]string{"finding", inv.Domain, inv.CreatedAt, inv.Resolver, f.Category, f.Severity, "", "", CSVSafe(f.Description), CSVSafe(f.Evidence), CSVSafe(f.Remediation)})
	}
	cw.Flush()
	return cw.Error()
}

// WriteTable writes a generic CSV table with formula-injection protection.
func WriteTable(w io.Writer, header []string, rows [][]string) error {
	cw := csv.NewWriter(w)
	cw.Write(header)
	for _, row := range rows {
		safe := make([]string, len(row))
		for i, c := range row {
			safe[i] = CSVSafe(c)
		}
		cw.Write(safe)
	}
	cw.Flush()
	return cw.Error()
}

func WriteHTML(w io.Writer, r *Report) error {
	return htmlTmpl.Execute(w, r)
}

var htmlTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"lower": strings.ToLower,
}).Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DNS Sentinel report — {{.Investigation.Domain}}</title>
<style>
:root{--bg:#f5f7fa;--card:#fff;--text:#0f1b33;--muted:#5b6b86;--border:#dfe5ee;--accent:#0b7fa8;--crit:#d92d3a;--warn:#e07b00;--info:#2563eb;--unk:#6b7280}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--card:#151b23;--text:#e6edf3;--muted:#8b98a9;--border:#27303c;--accent:#38bdf8;--crit:#f2555f;--warn:#f5a524;--info:#60a5fa;--unk:#9aa4b2}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:980px;margin:0 auto;padding:32px 20px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 10px}
.muted{color:var(--muted)}.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:16px 18px;margin-bottom:14px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.stat b{display:block;font-size:22px}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--border);vertical-align:top;word-break:break-word}
th{color:var(--muted);font-weight:600}code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px}
.sev{display:inline-block;padding:1px 8px;border-radius:999px;font-size:11px;font-weight:700;color:#fff}
.CRITICAL{background:var(--crit)}.WARNING{background:var(--warn)}.INFO{background:var(--info)}.UNKNOWN{background:var(--unk)}
.tag{display:inline-block;border:1px solid var(--border);border-radius:6px;padding:0 6px;margin-right:4px;font-size:12px}
footer{margin-top:28px;font-size:12px;color:var(--muted)}
@media print{body{background:#fff;color:#000}.card{break-inside:avoid}}
</style></head><body><main>
<h1>DNS investigation report</h1>
<div class="muted">{{.Investigation.Domain}} · investigated {{.Investigation.CreatedAt}} · resolver {{.Investigation.Resolver}} · report generated {{.GeneratedAt}}</div>

<h2>Summary</h2>
<div class="card"><p style="margin-top:0">{{.Summary}}</p>
<div class="grid">
{{if .Investigation.Score}}<div class="stat"><span class="muted">Posture score</span><b>{{.Investigation.Score}}/100 · {{.Investigation.Grade}}</b></div>{{end}}
<div class="stat"><span class="muted">Critical</span><b>{{.Investigation.Critical}}</b></div>
<div class="stat"><span class="muted">Warning</span><b>{{.Investigation.Warning}}</b></div>
<div class="stat"><span class="muted">Info</span><b>{{.Investigation.Info}}</b></div>
<div class="stat"><span class="muted">Unverified</span><b>{{.Investigation.Unknown}}</b></div>
</div>
{{if .Investigation.Tags}}<p>{{range .Investigation.Tags}}<span class="tag">{{.}}</span>{{end}}</p>{{end}}
{{if .Investigation.Notes}}<p><b>Notes:</b> {{.Investigation.Notes}}</p>{{end}}
</div>

{{if .Recommendations}}<h2>Recommendations</h2><div class="card"><ol style="margin:0;padding-left:20px">
{{range .Recommendations}}<li><span class="sev {{.Severity}}">{{.Severity}}</span> <b>{{.Category}}</b> — {{.Action}}</li>{{end}}
</ol></div>{{end}}

{{if .Investigation.Findings}}<h2>Security findings</h2><div class="card"><table>
<thead><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Evidence</th></tr></thead><tbody>
{{range .Investigation.Findings}}<tr><td><span class="sev {{.Severity}}">{{.Severity}}</span></td><td>{{.Category}}</td><td>{{.Description}}</td><td><code>{{.Evidence}}</code></td></tr>{{end}}
</tbody></table></div>{{end}}

{{if .Investigation.Records}}<h2>DNS records</h2>
{{range .Investigation.Records}}<div class="card"><b>{{.Type}}</b> <span class="muted">· rcode {{if .Rcode}}{{.Rcode}}{{else}}n/a{{end}} · {{.LatencyMs}} ms</span>
{{if .Error}}<p class="muted">Query failed: {{.Error}}</p>{{else if not .Answers}}<p class="muted">No records returned.</p>{{else}}
<table><thead><tr><th>Name</th><th>TTL</th><th>Value</th></tr></thead><tbody>
{{range .Answers}}<tr><td><code>{{.Name}}</code></td><td>{{.TTL}}</td><td><code>{{.Value}}</code></td></tr>{{end}}
</tbody></table>{{end}}</div>{{end}}{{end}}

<footer>Generated by {{.Tool}}. The posture score is a heuristic of DNS-visible email and DNS hygiene (start 100; −20 per critical finding, −7 per warning; unverified checks are excluded and reduce coverage). It is not a vulnerability assessment, and the presence of a record does not by itself make a domain secure.</footer>
</main></body></html>`))
