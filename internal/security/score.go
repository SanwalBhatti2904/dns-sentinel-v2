package security

import "math"

// Scoring methodology (documented in README and exposed at /api/v1/scoring).
//
//	posture score = 100 - sum of deductions, floored at 0
//	  CRITICAL finding: -20     WARNING finding: -7
//	  INFO / UNKNOWN:   0 (UNKNOWN is never rewarded)
//	coverage      = evaluated categories / 5 (SPF, DMARC, DKIM, CAA, DNSSEC);
//	                a category is "evaluated" when at least one of its findings is not UNKNOWN
//	risk (0-10)   = (100 - score) / 10, one decimal
//	grade         = A >= 90, B >= 80, C >= 70, D >= 60, F otherwise
//
// A score is withheld (nil) when no category could be evaluated. The score is
// a heuristic indicator of DNS-visible mail and DNS hygiene; it is not a
// vulnerability assessment and says nothing about the security of hosts.
const (
	DeductCritical = 20
	DeductWarning  = 7
)

type Score struct {
	Value     int     `json:"value"`
	Risk      float64 `json:"risk"`
	Grade     string  `json:"grade"`
	Coverage  int     `json:"coverage"`
	Evaluated int     `json:"evaluated_categories"`
	Total     int     `json:"total_categories"`
	Partial   bool    `json:"partial"`
}

// Methodology describes the scoring rules in machine-readable form.
func Methodology() map[string]interface{} {
	return map[string]interface{}{
		"start":      100,
		"deductions": map[string]int{"CRITICAL": DeductCritical, "WARNING": DeductWarning, "INFO": 0, "UNKNOWN": 0},
		"categories": Categories,
		"risk":       "(100 - score) / 10, range 0-10",
		"grades":     map[string]int{"A": 90, "B": 80, "C": 70, "D": 60, "F": 0},
		"notes": []string{
			"UNKNOWN findings are excluded from the score and lower the coverage figure instead.",
			"The score is a heuristic of DNS-visible email and DNS hygiene, not a vulnerability assessment.",
			"A score is withheld when no category could be evaluated.",
		},
	}
}

func ComputeScore(findings []Finding) *Score {
	evaluated := map[string]bool{}
	score := 100
	for _, f := range findings {
		if f.Severity != SeverityUnableToVerify {
			evaluated[f.Category] = true
		}
		switch f.Severity {
		case SeverityConfirmedIssue:
			score -= DeductCritical
		case SeverityPotentialConcern:
			score -= DeductWarning
		}
	}
	n := 0
	for _, c := range Categories {
		if evaluated[c] {
			n++
		}
	}
	if n == 0 {
		return nil
	}
	if score < 0 {
		score = 0
	}
	grade := "F"
	switch {
	case score >= 90:
		grade = "A"
	case score >= 80:
		grade = "B"
	case score >= 70:
		grade = "C"
	case score >= 60:
		grade = "D"
	}
	return &Score{
		Value:     score,
		Risk:      math.Round(float64(100-score)) / 10,
		Grade:     grade,
		Coverage:  n * 100 / len(Categories),
		Evaluated: n,
		Total:     len(Categories),
		Partial:   n < len(Categories),
	}
}
