// Correlation layer of the evasion engine.
//
// The rule engine answers "which sandbox probes did the sample make?"; this
// file answers the two questions an analyst actually asks on top of that:
//
//  1. How confident are we that the sample is deliberately anti-sandbox?
//     Score() folds the individual findings into one weighted 0-100
//     anti-sandbox index (severity x category-diversity x repetition) with a
//     coarse verdict band.
//  2. Did the probes arrive as an orchestrated *burst*?
//     DetectBursts() looks for several distinct probe categories firing
//     inside a short time window — the signature of a sample running its
//     full environment-check routine in one go, rather than incidentally
//     calling one of the watched APIs.
//
// PostureGaps() closes the loop from the defensive side: it reports which
// documented probe surfaces the current EnvProfile schema cannot defeat yet,
// so image/preparation work can be prioritised.
//
// COMPLIANCE NOTE: all logic below is original. It is modelled on publicly
// documented sandbox-evasion behaviour and the MITRE ATT&CK T1497 family
// (public knowledge); nothing was copied from a third-party sandbox, vendor,
// or feed.
package evasion

import (
	"strings"
	"sync"

	"github.com/eaglesandbox/eaglesandbox/internal/proto"
)

// CatProbeBurst is the synthetic category used by DetectBursts findings. It
// deliberately sits outside the seven primary categories so a burst never
// inflates a single probe class in the correlation statistics.
const CatProbeBurst Category = "probe_burst"

// severityWeight maps a rule severity to its contribution to the
// anti-sandbox index. Unknown severities count as low.
func severityWeight(sev string) int {
	switch strings.ToLower(sev) {
	case "critical":
		return 10
	case "high":
		return 6
	case "medium":
		return 3
	case "low":
		return 1
	default:
		return 1
	}
}

// CategoryStat is the per-category rollup inside a Correlation.
type CategoryStat struct {
	Findings int `json:"findings"` // distinct rules that fired in this category
	Events   int `json:"events"`   // total matched events across those rules
	Weight   int `json:"weight"`   // summed severity weights of the findings
}

// Correlation is the aggregate anti-sandbox assessment derived from a set of
// evasion findings.
type Correlation struct {
	Index              int                       `json:"index"`   // 0-100 weighted anti-sandbox index
	Verdict            string                    `json:"verdict"` // clean|suspect|likely|evasive
	Findings           int                       `json:"findings"`
	Events             int                       `json:"events"` // total matched events
	DistinctCategories int                       `json:"distinct_categories"`
	Categories         map[Category]CategoryStat `json:"categories"`
}

// Score folds findings into a weighted anti-sandbox index.
//
// The raw score sums, per finding, the rule's severity weight plus a capped
// repetition bonus (probing the same tell over and over is itself a signal,
// but should not dominate). The sum is then multiplied by a category-
// diversity factor: one extra 12% per distinct probe category beyond the
// first. A sample that touches five different categories is far more likely
// to be running a deliberate environment-check routine than one that happens
// to call a single watched API.
//
// The result is clamped to 0-100 and banded into a verdict:
//
//	clean   <  5   — nothing (or a single incidental low-severity probe)
//	suspect < 25   — a few low/medium probes, possibly legitimate
//	likely  < 55   — several weighted probes; anti-sandbox intent probable
//	evasive >= 55  — diverse and/or severe probing; treat as anti-sandbox
//
// Score is monotonic: adding findings can never lower the index.
func Score(findings []Finding) Correlation {
	corr := Correlation{
		Verdict:    "clean",
		Categories: map[Category]CategoryStat{},
	}
	if len(findings) == 0 {
		return corr
	}

	raw := 0
	for _, f := range findings {
		w := severityWeight(f.Severity)
		reps := len(f.EventSeqs) - 1
		if reps < 0 {
			reps = 0
		}
		if reps > 6 {
			reps = 6 // cap the repetition bonus so one hammered rule cannot swamp diversity
		}
		raw += w + reps

		evts := len(f.EventSeqs)
		if evts < 1 {
			evts = 1
		}
		st := corr.Categories[f.Category]
		st.Findings++
		st.Events += evts
		st.Weight += w
		corr.Categories[f.Category] = st
		corr.Events += evts
	}

	mult := 100 + 12*(len(corr.Categories)-1) // integer percent, >= 100
	idx := raw * mult / 100
	if idx > 100 {
		idx = 100
	}
	if idx < 0 {
		idx = 0
	}

	corr.Index = idx
	corr.Findings = len(findings)
	corr.DistinctCategories = len(corr.Categories)
	switch {
	case idx < 5:
		corr.Verdict = "clean"
	case idx < 25:
		corr.Verdict = "suspect"
	case idx < 55:
		corr.Verdict = "likely"
	default:
		corr.Verdict = "evasive"
	}
	return corr
}

// ---------------------------------------------------------------------------
// burst detection
// ---------------------------------------------------------------------------

var (
	burstEngineOnce sync.Once
	burstEngineRef  *Engine
)

// builtinBurstEngine is the lazily-built, read-only engine over BuiltinRules
// used to classify individual events into evasion categories during burst
// detection. It is constructed once and shared; Engine.Scan/matching are
// side-effect free.
func builtinBurstEngine() *Engine {
	burstEngineOnce.Do(func() {
		burstEngineRef = NewEngine(BuiltinRules())
	})
	return burstEngineRef
}

// probeCategory returns the evasion category the builtin rule set would
// attribute to a single event, or ("", false) when no rule matches. Lineage
// rules are excluded: ancestry anomalies are not environment probes.
func (e *Engine) probeCategory(ev proto.BehaviorEvent) (Category, bool) {
	lv := lowercaseEvent(ev)
	if bucket := e.cats[ev.Category]; len(bucket) > 0 {
		for _, c := range bucket {
			if c.match(ev, lv) {
				return c.rule.Category, true
			}
		}
	}
	if bucket := e.apis[lv.api]; len(bucket) > 0 {
		for _, c := range bucket {
			if c.match(ev, lv) {
				return c.rule.Category, true
			}
		}
	}
	for _, c := range e.wild {
		if c.match(ev, lv) {
			return c.rule.Category, true
		}
	}
	return "", false
}

// DetectBursts finds short windows in which the sample fired probes across at
// least minCats distinct evasion categories — the temporal signature of a
// sample running its whole environment-check routine at once. Each qualifying
// window yields one synthetic Finding with rule id "EAGLE-EV-BURST" carrying
// the sequences of the probe events inside the window. Windows are greedy and
// non-overlapping: after a burst is reported, scanning resumes behind it.
//
// windowMs is milliseconds (event timestamps are microseconds); minCats is
// clamped to at least 2 because a burst is by definition cross-category.
func DetectBursts(events []proto.BehaviorEvent, minCats int, windowMs int64) []Finding {
	if minCats < 2 {
		minCats = 2
	}
	if windowMs <= 0 || len(events) == 0 {
		return nil
	}
	evs := append([]proto.BehaviorEvent(nil), events...)
	sortEvents(evs)

	eng := builtinBurstEngine()
	windowMicros := windowMs * 1000

	var out []Finding
	i := 0
	for i < len(evs) {
		j := i
		for j+1 < len(evs) && evs[j+1].Timestamp-evs[i].Timestamp <= windowMicros {
			j++
		}
		cats := map[Category]int{}
		var seqs []int64
		var first int64
		for k := i; k <= j; k++ {
			c, ok := eng.probeCategory(evs[k])
			if !ok {
				continue
			}
			cats[c]++
			seqs = append(seqs, evs[k].Seq)
			if len(seqs) == 1 {
				first = evs[k].Timestamp
			}
		}
		if len(cats) >= minCats {
			severity := "medium"
			if len(cats) >= 3 {
				severity = "high"
			}
			out = append(out, Finding{
				RuleID:      "EAGLE-EV-BURST",
				RuleName:    "Cross-category sandbox-probe burst",
				Tactic:      "Defense Evasion",
				Technique:   "T1497",
				Category:    CatProbeBurst,
				Severity:    severity,
				Description: "Multiple distinct sandbox-detection probes fired within a short window, indicating an orchestrated environment-check routine rather than incidental use of a single watched API.",
				FirstSeen:   first,
				Evidence: itoa(len(seqs)) + " probe events across " + itoa(len(cats)) +
					" categories within " + itoa(int(windowMs)) + " ms",
				EventSeqs:          seqs,
				RecommendedControl: "Treat the burst as one evasion attempt: extend the analysis window, keep time fuzzing active, and re-verify every probe surface listed in the stealth posture.",
			})
			i = j + 1 // non-overlapping: resume behind the reported burst
			continue
		}
		i++
	}
	return out
}

// ---------------------------------------------------------------------------
// posture gap analysis
// ---------------------------------------------------------------------------

// PostureGaps reports which documented sandbox-probe surfaces the current
// environment profile does NOT defeat. The list has two parts:
//
//   - conditional gaps: surfaces the EnvProfile schema can express but whose
//     values in this profile are still weak (VM-vendor MAC, tiny RAM, absent
//     mouse, near-zero uptime, incoherent locale, ...);
//   - structural gaps: surfaces the EnvProfile schema cannot express at all
//     yet (battery, audio, printers, USB tree, prefetch, CPUID leaves, raw
//     firmware tables, activation state). These are always listed so image
//     preparation work can be prioritised; they are the reason the evasion
//     rule set (EAGLE-EV-029+) exists.
//
// A nil profile reports a single total-exposure gap.
func PostureGaps(p *proto.EnvProfile) []string {
	if p == nil {
		return []string{"no environment profile supplied: every documented probe surface is exposed"}
	}
	var gaps []string

	up := strings.ToUpper(p.Hostname)
	if strings.Contains(up, "ANALYSIS") || strings.HasPrefix(up, "WIN-") {
		gaps = append(gaps, "hostname probe (GetComputerNameEx): profile hostname matches sandbox naming conventions")
	}
	if isVirtMAC(p.MacAddress) {
		gaps = append(gaps, "MAC OUI probe (GetAdaptersInfo/GetIfTable): profile address leaks a virtualization vendor")
	}
	if isVirtIdent(p.BiosVendor) || isVirtIdent(p.BoardVendor) || isVirtIdent(p.SystemManufacturer) ||
		isVirtIdent(p.DiskModel) || isVirtIdent(p.GpuName) || isVirtIdent(p.CpuName) || isVirtIdent(p.BiosVersion) {
		gaps = append(gaps, "firmware/hardware string probe (WMI/SMBIOS/registry): profile identifiers leak a virtualization vendor")
	}
	if p.LogicalProcessors < 2 {
		gaps = append(gaps, "processor-count probe (GetSystemInfo): profile exposes fewer than two logical cores")
	}
	if p.RamMB < 2048 {
		gaps = append(gaps, "memory-size probe (GlobalMemoryStatusEx): profile exposes less than 2 GB of RAM")
	}
	if p.ScreenWidth < 1024 || p.ScreenHeight < 768 {
		gaps = append(gaps, "display-resolution probe (GetSystemMetrics/EnumDisplaySettings): profile exposes a small desktop")
	}
	if !p.MousePresent || !p.KeyboardPresent {
		gaps = append(gaps, "input-device presence probe (GetSystemMetrics/GetRawInputData): profile lacks mouse or keyboard")
	}
	if p.UptimeSeconds < 3600 {
		gaps = append(gaps, "uptime / boot-time probe (GetTickCount64 vs boot timestamp): profile uptime is under one hour")
	}
	if len(p.InstalledSoftware) == 0 {
		gaps = append(gaps, "installed-software enumeration probe (registry App Paths): profile exposes an empty software list")
	}
	if strings.TrimSpace(p.SystemLocale) == "" {
		gaps = append(gaps, "locale/timezone coherence probe (GetDynamicTimeZoneInformation): profile has no system locale")
	}

	// Surfaces the EnvProfile schema cannot express yet — always open.
	gaps = append(gaps,
		"battery presence probe (GetSystemPowerStatus): no battery field in EnvProfile",
		"audio device probe (waveInGetNumDevs): no audio field in EnvProfile",
		"printer probe (EnumPrinters): no printer field in EnvProfile",
		"USB device-tree probe (SetupDiGetClassDevs): no USB field in EnvProfile",
		"prefetch / recent-documents probe: profile cannot seed user-history artifacts",
		"process-count probe: profile cannot control guest process population",
		"CPUID hypervisor vendor probe: profile cannot override CPUID leaves",
		"firmware-table probe (GetSystemFirmwareTable RSMB/ACPI): profile cannot rewrite SMBIOS tables",
		"activation grace-period probe: profile does not model Windows activation state",
	)
	return gaps
}
