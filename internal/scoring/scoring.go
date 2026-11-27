// Package scoring fuses the outputs of the individual detection engines into a
// single, explainable verdict for one analysis run.
//
// It consumes the IOA findings, the evasion (anti-sandbox probe) findings, the
// tamper-detection severities and the IOC count, and produces a weighted
// 0-100 score with a five-band verdict (clean/low/medium/high/critical), a
// confidence estimate and behavioural family clues (ransomware, infostealer,
// injector, downloader) derived from rule identifiers and category statistics.
//
// COMPLIANCE NOTE: the scoring model below was authored independently for
// EagleSandbox. Severity weights, decay tiers, verdict bands and family
// heuristics are original design choices informed only by public knowledge of
// malware behaviour and the MITRE ATT&CK taxonomy. No formula, threshold or
// wording was copied from any third-party sandbox, vendor product or rule set.
//
// SPDX-License-Identifier: GPL-3.0-only
// This file is part of EagleSandbox.
package scoring

import (
	"math"
	"sort"
	"strings"

	"github.com/eaglesandbox/eaglesandbox/internal/evasion"
	"github.com/eaglesandbox/eaglesandbox/internal/ioa"
)

// Result is the fused verdict for one analysis run. It is safe to serialise
// directly into the report JSON.
type Result struct {
	Score         int          `json:"score"`          // weighted total, 0-100
	Verdict       string       `json:"verdict"`        // clean|low|medium|high|critical
	Confidence    int          `json:"confidence"`     // 0-100 evidence-based confidence
	IOAScore      int          `json:"ioa_score"`      // contribution of IOA findings (cap 70)
	EvasionScore  int          `json:"evasion_score"`  // contribution of sandbox probes (cap 20)
	TamperScore   int          `json:"tamper_score"`   // contribution of tamper severities (cap 30)
	IOCBonus      int          `json:"ioc_bonus"`      // contribution of extracted IOCs (cap 8)
	IOCCount      int          `json:"ioc_count"`      // number of IOCs supplied
	MaxSeverity   string       `json:"max_severity"`   // highest severity seen across inputs
	DistinctRules int          `json:"distinct_rules"` // unique rule ids that fired
	FamilyClues   []FamilyClue `json:"family_clues"`   // behavioural family hints
}

// FamilyClue is one candidate malware family with the signals that produced it.
type FamilyClue struct {
	Family     string   `json:"family"`     // ransomware|infostealer|injector|downloader
	Confidence int      `json:"confidence"` // 0-95
	Signals    []string `json:"signals"`    // human-readable contributing evidence
}

// Verdict bands.
const (
	VerdictClean    = "clean"
	VerdictLow      = "low"
	VerdictMedium   = "medium"
	VerdictHigh     = "high"
	VerdictCritical = "critical"
)

// Severity weights for the primary IOA axis. Repeated findings of the same
// axis decay (see decayFactor) so that a noisy rule cannot single-handedly
// saturate the score ("封顶衰减").
var ioaWeights = map[string]int{"critical": 25, "high": 12, "medium": 5, "low": 1}

// Evasion probes are suspicious intent, not confirmed compromise, so they carry
// roughly half the weight of an IOA hit.
var evasionWeights = map[string]int{"critical": 12, "high": 6, "medium": 3, "low": 1}

// Tamper findings (agent integrity attacks) are strong evidence the sample
// actively fought the sandbox.
var tamperWeights = map[string]int{"critical": 20, "high": 10, "medium": 5, "low": 2}

// Sub-score caps keep any single axis from dominating the total.
const (
	ioaCap     = 70
	evasionCap = 20
	tamperCap  = 30
	iocCap     = 8
)

// decayFactor returns the contribution factor for the item at position idx of
// a severity-descending list: full weight for the first three hits, then a
// stepped decay.
func decayFactor(idx int) float64 {
	switch {
	case idx < 3:
		return 1.0
	case idx < 6:
		return 0.5
	case idx < 10:
		return 0.25
	default:
		return 0.1
	}
}

// weightedSum sums weights over severities, sorted descending so the decay
// applies to the least significant repetitions first. Unknown severities are
// treated as "low".
func weightedSum(sevs []string, weights map[string]int) float64 {
	rank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}
	sorted := append([]string(nil), sevs...)
	sort.SliceStable(sorted, func(i, j int) bool {
		ri, ok := rank[strings.ToLower(sorted[i])]
		if !ok {
			ri = 4
		}
		rj, ok := rank[strings.ToLower(sorted[j])]
		if !ok {
			rj = 4
		}
		return ri < rj
	})
	var sum float64
	for i, s := range sorted {
		w, ok := weights[strings.ToLower(s)]
		if !ok {
			w = weights["low"]
		}
		sum += float64(w) * decayFactor(i)
	}
	return sum
}

// Verdict fuses all detection axes into a single Result.
//
// tamperSeverities is deliberately a plain []string of severity labels
// ("critical"/"high"/"medium"/"low") rather than a typed dependency: the
// antitamper engine is developed in parallel and the integrator maps its
// findings' severities into this slice.
func Verdict(ioaFindings []ioa.Finding, evFindings []evasion.Finding, tamperSeverities []string, iocCount int) Result {
	var r Result
	return fill(ioaFindings, evFindings, tamperSeverities, iocCount, &r)
}

func fill(ioaFindings []ioa.Finding, evFindings []evasion.Finding, tamperSeverities []string, iocCount int, r *Result) Result {
	// --- IOA axis ---
	var ioaSevs []string
	distinct := map[string]struct{}{}
	var ioaTech []string
	var ioaNames []string
	for _, f := range ioaFindings {
		ioaSevs = append(ioaSevs, f.Severity)
		distinct[f.RuleID] = struct{}{}
		ioaTech = append(ioaTech, f.Technique)
		ioaNames = append(ioaNames, f.RuleName)
	}

	// --- Evasion axis ---
	var evSevs []string
	evCats := map[evasion.Category]struct{}{}
	for _, f := range evFindings {
		evSevs = append(evSevs, f.Severity)
		evCats[f.Category] = struct{}{}
		distinct[f.RuleID] = struct{}{}
	}

	r.DistinctRules = len(distinct)
	r.MaxSeverity = maxSeverity(ioaSevs, evSevs, tamperSeverities)

	ioaRaw := weightedSum(ioaSevs, ioaWeights)
	evRaw := weightedSum(evSevs, evasionWeights) + float64(minInt(len(evCats), 7)*3)
	tamperRaw := weightedSum(tamperSeverities, tamperWeights)
	iocBonus := float64(minInt(iocCount, iocCap))

	r.IOAScore = capRound(ioaRaw, ioaCap)
	r.EvasionScore = capRound(evRaw, evasionCap)
	r.TamperScore = capRound(tamperRaw, tamperCap)
	r.IOCBonus = capRound(iocBonus, iocCap)

	// The total sums the capped axis contributions, so no single axis can
	// push the verdict past its own ceiling.
	total := float64(r.IOAScore) + float64(r.EvasionScore) + float64(r.TamperScore) + float64(r.IOCBonus)
	r.Score = int(math.Min(100, math.Round(total)))
	r.Verdict = band(r.Score)
	r.Confidence = confidence(r.Score, len(distinct), len(evCats), iocCount, len(tamperSeverities), len(ioaFindings)+len(evFindings))
	r.FamilyClues = familyClues(ioaTech, ioaNames, evCats, iocCount)
	r.IOCCount = iocCount
	return *r
}

// band maps a total score to the five verdict bands.
func band(score int) string {
	switch {
	case score < 5:
		return VerdictClean
	case score < 25:
		return VerdictLow
	case score < 50:
		return VerdictMedium
	case score < 75:
		return VerdictHigh
	default:
		return VerdictCritical
	}
}

func capRound(v float64, cap int) int {
	if v < 0 {
		v = 0
	}
	if v > float64(cap) {
		v = float64(cap)
	}
	return int(math.Round(v))
}

func maxSeverity(groups ...[]string) string {
	rank := map[string]int{"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
	best := "none"
	for _, g := range groups {
		for _, s := range g {
			ls := strings.ToLower(s)
			if rank[ls] > rank[best] {
				best = ls
			}
		}
	}
	return best
}

func confidence(score, distinctRules, evCategories, iocCount, tamperCount, totalFindings int) int {
	if score < 5 && totalFindings == 0 && tamperCount == 0 {
		// Nothing fired at all: a clean verdict is as trustworthy as the
		// coverage of the engines, so report a solid but not perfect value.
		return 80
	}
	c := 35
	c += minInt(distinctRules*5, 30)
	c += minInt(evCategories*5, 15)
	c += minInt(iocCount, 10)
	c += minInt(tamperCount*3, 10)
	if c > 95 {
		c = 95
	}
	if c < 10 {
		c = 10
	}
	return c
}

// familyClues derives behavioural family hints from ATT&CK technique prefixes,
// rule-name keywords and probe-category statistics. Rule identifiers in
// EagleSandbox share the "EAGLE-" prefix, so the discriminating information is
// the technique field and the rule semantics.
func familyClues(ioaTech, ioaNames []string, evCats map[evasion.Category]struct{}, iocCount int) []FamilyClue {
	type acc struct {
		signals []string
		score   int
	}
	fams := map[string]*acc{}
	add := func(family, signal string, pts int) {
		a := fams[family]
		if a == nil {
			a = &acc{}
			fams[family] = a
		}
		a.signals = append(a.signals, signal)
		a.score += pts
	}

	techPrefix := func(tech, prefix string) bool {
		return strings.HasPrefix(strings.ToUpper(strings.TrimSpace(tech)), prefix)
	}
	nameHas := func(name string, needles ...string) bool {
		l := strings.ToLower(name)
		for _, n := range needles {
			if strings.Contains(l, n) {
				return true
			}
		}
		return false
	}

	for i, t := range ioaTech {
		switch {
		case techPrefix(t, "T1486"), techPrefix(t, "T1485"), techPrefix(t, "T1490"), techPrefix(t, "T1489"):
			add("ransomware", "impact technique "+t, 30)
		case techPrefix(t, "T1003"), techPrefix(t, "T1056"), techPrefix(t, "T1555"), techPrefix(t, "T1539"):
			add("infostealer", "credential-access technique "+t, 30)
		case techPrefix(t, "T1055"):
			add("injector", "injection technique "+t, 30)
		case techPrefix(t, "T1105"), techPrefix(t, "T1071"):
			add("downloader", "transfer/C2 technique "+t, 25)
		}
		if i < len(ioaNames) {
			n := ioaNames[i]
			switch {
			case nameHas(n, "encrypt", "shadow copy", "ransom", "recover"):
				add("ransomware", "rule name "+n, 20)
			case nameHas(n, "lsass", "credential", "password", "browser", "token"):
				add("infostealer", "rule name "+n, 20)
			case nameHas(n, "inject", "hollow", "remote thread", "apc"):
				add("injector", "rule name "+n, 20)
			case nameHas(n, "download", "beacon", "c2", "ingress"):
				add("downloader", "rule name "+n, 20)
			}
		}
	}

	if _, ok := evCats[evasion.CatVMCheck]; ok {
		add("downloader", "sandbox-vm probing typical of droppers", 5)
	}
	if iocCount > 0 {
		add("downloader", "network indicators extracted", 10)
	}

	out := make([]FamilyClue, 0, len(fams))
	for name, a := range fams {
		conf := a.score
		if conf > 95 {
			conf = 95
		}
		sort.Strings(a.signals)
		out = append(out, FamilyClue{Family: name, Confidence: conf, Signals: a.signals})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Confidence != out[j].Confidence {
			return out[i].Confidence > out[j].Confidence
		}
		return out[i].Family < out[j].Family
	})
	return out
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
