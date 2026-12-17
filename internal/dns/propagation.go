package dns

import (
	"sort"
	"strings"
	"sync"
	"time"
)

// ResolverOutcome is one resolver's answer in a propagation comparison.
type ResolverOutcome struct {
	Resolver  string   `json:"resolver"`
	OK        bool     `json:"ok"`
	Rcode     string   `json:"rcode,omitempty"`
	LatencyMs int64    `json:"latency_ms"`
	Values    []string `json:"values"`
	Answers   []Answer `json:"answers"`
	Error     string   `json:"error,omitempty"`
	Group     int      `json:"group"`
}

// PropagationReport compares the answers several resolvers return for a name.
type PropagationReport struct {
	Domain       string            `json:"domain"`
	QueryType    string            `json:"type"`
	Outcomes     []ResolverOutcome `json:"outcomes"`
	Groups       [][]string        `json:"groups"`
	Consistent   bool              `json:"consistent"`
	Answered     int               `json:"answered"`
	Failed       int               `json:"failed"`
	WallMs       int64             `json:"wall_ms"`
	SumLatencyMs int64             `json:"sum_latency_ms"`
	Note         string            `json:"note"`
}

// Compare queries every resolver at the same time (bounded by maxParallel)
// and groups resolvers by the set of answers they return. TTLs are ignored
// because caches legitimately return different remaining TTLs.
func Compare(domain, qtype string, resolvers []string, timeout time.Duration, retries, maxParallel int) *PropagationReport {
	if maxParallel < 1 {
		maxParallel = 4
	}
	rep := &PropagationReport{
		Domain:    domain,
		QueryType: strings.ToUpper(qtype),
		Outcomes:  make([]ResolverOutcome, len(resolvers)),
	}

	start := time.Now()
	sem := make(chan struct{}, maxParallel)
	var wg sync.WaitGroup
	for i, rs := range resolvers {
		wg.Add(1)
		go func(i int, rs string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			out := ResolverOutcome{Resolver: rs, Values: []string{}, Answers: []Answer{}}
			t0 := time.Now()
			res := Resolve(domain, qtype, rs, timeout, retries)
			if res.Err != nil {
				out.Error = res.Err.Error()
				out.LatencyMs = time.Since(t0).Milliseconds()
			} else {
				out.OK = true
				out.Rcode = res.Rcode
				out.LatencyMs = res.Latency.Milliseconds()
				out.Answers = res.Answers
				for _, a := range res.Answers {
					if IsDNSSECMetadata(a.Type, qtype) {
						continue // per-query signatures would look like disagreement
					}
					out.Values = append(out.Values, a.Name+" "+a.Type+" "+a.Value)
				}
				sort.Strings(out.Values)
			}
			rep.Outcomes[i] = out
		}(i, rs)
	}
	wg.Wait()
	rep.WallMs = time.Since(start).Milliseconds()

	index := map[string]int{}
	for i := range rep.Outcomes {
		o := &rep.Outcomes[i]
		rep.SumLatencyMs += o.LatencyMs
		if !o.OK {
			rep.Failed++
			o.Group = -1
			continue
		}
		rep.Answered++
		key := o.Rcode + "\x00" + strings.Join(o.Values, "\x00")
		g, ok := index[key]
		if !ok {
			g = len(rep.Groups)
			index[key] = g
			rep.Groups = append(rep.Groups, []string{})
		}
		o.Group = g
		rep.Groups[g] = append(rep.Groups[g], o.Resolver)
	}
	rep.Consistent = rep.Answered > 1 && len(rep.Groups) == 1 && rep.Failed == 0
	switch {
	case rep.Answered == 0:
		rep.Note = "No resolver returned an answer."
	case len(rep.Groups) > 1:
		rep.Note = "Resolvers returned different answers. This can indicate an in-progress change, but round-robin or geo-aware DNS also produces differing answers."
	case rep.Failed > 0:
		rep.Note = "All responding resolvers agree, but some resolvers failed to answer."
	default:
		rep.Note = "All resolvers returned the same answer set (TTLs ignored)."
	}
	return rep
}
