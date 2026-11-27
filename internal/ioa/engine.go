// Package ioa implements EagleSandbox's behavioral detection engine.
//
// Unlike signature (IOC) matching which looks for known indicators, an
// Indicator of Attack (IOA) describes the *behavior* of an action or a chain
// of actions. The engine below evaluates a declarative rule set against the
// stream of BehaviorEvents produced by the guest agent.
//
// Detection primitives (all original, no external rule format copied):
//   - simple match: a single event satisfies a predicate;
//   - sequence:     an ordered chain of predicates within one process and a
//     bounded time window (e.g. allocate -> write -> remote thread);
//   - threshold:    the same predicate fires at least N times inside a sliding
//     time window (e.g. rapid DNS beaconing, mass file writes).
//
// This file is part of EagleSandbox, an independent clean-room reimplementation.
package ioa

import (
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/eaglesandbox/eaglesandbox/internal/proto"
)

// Category is an alias so rule authors can reference event categories without
// importing the proto package explicitly.
type Category = proto.EventCategory

// Matcher is a predicate over a single BehaviorEvent.
type Matcher struct {
	Category Category `json:"category,omitempty"`
	API      string   `json:"api,omitempty"`
	Action   string   `json:"action,omitempty"`
	// Field selects the event field to test: target|detail|pname|api|action|category.
	Field string `json:"field,omitempty"`
	// Op is one of: equals|contains|prefix|suffix|regex. Default is contains.
	Op string `json:"op,omitempty"`
	// Value is the comparison operand for a single-value test.
	Value string `json:"value,omitempty"`
	// Values + Mode support multi-value tests. Mode is "any" (OR) or "all" (AND).
	Values []string `json:"values,omitempty"`
	Mode   string   `json:"mode,omitempty"`
}

// Sequence correlates an ordered set of Matchers within a single process.
type Sequence struct {
	Steps    []Matcher `json:"steps"`
	WindowMs int64     `json:"window_ms"`
}

// Threshold fires when the base Matcher is satisfied at least Count times
// inside any sliding window of WithinMs milliseconds.
type Threshold struct {
	Count    int   `json:"count"`
	WithinMs int64 `json:"within_ms"`
}

// Rule is a declarative IOA rule. Exactly one of Sequence / Threshold should be
// set; when neither is present the rule is a simple single-event match.
type Rule struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Tactic      string     `json:"tactic"`
	Technique   string     `json:"technique"`
	Severity    string     `json:"severity"`
	Description string     `json:"description"`
	Match       Matcher    `json:"match"`
	Sequence    *Sequence  `json:"sequence,omitempty"`
	Threshold   *Threshold `json:"threshold,omitempty"`
}

// Finding is one IOA hit produced by the engine.
type Finding struct {
	RuleID      string  `json:"rule_id"`
	RuleName    string  `json:"rule_name"`
	Tactic      string  `json:"tactic"`
	Technique   string  `json:"technique"`
	Severity    string  `json:"severity"`
	Description string  `json:"description"`
	FirstSeen   int64   `json:"first_seen"`
	Evidence    string  `json:"evidence"`
	EventSeqs   []int64 `json:"event_seqs"`
}

// Engine holds the active rule set and evaluates event streams.
type Engine struct {
	rules []Rule
}

// NewEngine builds an engine from a rule set.
func NewEngine(rules []Rule) *Engine {
	e := &Engine{}
	for _, r := range rules {
		e.AddRule(r)
	}
	return e
}

// AddRule registers a rule and pre-compiles any regex operands.
func (e *Engine) AddRule(r Rule) {
	compileMatchers(r.Match)
	if r.Sequence != nil {
		for _, s := range r.Sequence.Steps {
			compileMatchers(s)
		}
	}
	e.rules = append(e.rules, r)
}

// Rules returns the registered rule set (useful for documentation/exports).
func (e *Engine) Rules() []Rule { return e.rules }

// ---------------------------------------------------------------------------
// rule evaluation
// ---------------------------------------------------------------------------

// Scan evaluates all rules against the event stream and returns the findings.
// Events are processed in chronological order (sorted by timestamp then seq)
// so that sequence and threshold correlations are meaningful.
func (e *Engine) Scan(events []proto.BehaviorEvent) []Finding {
	evs := append([]proto.BehaviorEvent(nil), events...)
	sortEvents(evs)

	type ruleState struct {
		pending  []pendingSeq
		thr      map[uint32][]int64 // pid -> match timestamps (micros)
		simple   map[uint32][]int64 // pid -> matched seqs
		simpleTs map[uint32]int64   // pid -> first match timestamp
	}
	states := make([]*ruleState, len(e.rules))
	for i := range e.rules {
		states[i] = &ruleState{
			thr:      map[uint32][]int64{},
			simple:   map[uint32][]int64{},
			simpleTs: map[uint32]int64{},
		}
	}

	var findings []Finding

	for _, ev := range evs {
		for i, rule := range e.rules {
			st := states[i]
			if !matchEvent(rule.Match, ev) {
				continue
			}
			switch {
			case rule.Sequence != nil:
				// The base match is the first step of the chain.
				st.pending = append(st.pending, pendingSeq{
					pid:      ev.PID,
					nextStep: 0,
					startTs:  ev.Timestamp,
					seqs:     []int64{ev.Seq},
					detail:   []string{evidence(ev)},
				})
			case rule.Threshold != nil:
				st.thr[ev.PID] = append(st.thr[ev.PID], ev.Timestamp)
			default:
				if _, ok := st.simpleTs[ev.PID]; !ok {
					st.simpleTs[ev.PID] = ev.Timestamp
				}
				st.simple[ev.PID] = append(st.simple[ev.PID], ev.Seq)
			}
		}

		// Advance every in-flight sequence against this event.
		for i, rule := range e.rules {
			if rule.Sequence == nil {
				continue
			}
			st := states[i]
			kept := st.pending[:0]
			for _, ps := range st.pending {
				if ps.nextStep >= len(rule.Sequence.Steps) {
					continue
				}
				step := rule.Sequence.Steps[ps.nextStep]
				if ev.PID != ps.pid || !matchEvent(step, ev) {
					// Keep waiting unless the window expired.
					if rule.Sequence.WindowMs <= 0 || ev.Timestamp-ps.startTs <= rule.Sequence.WindowMs*1e6 {
						kept = append(kept, ps)
					}
					continue
				}
				ps.nextStep++
				ps.seqs = append(ps.seqs, ev.Seq)
				ps.detail = append(ps.detail, evidence(ev))
				if ps.nextStep >= len(rule.Sequence.Steps) {
					findings = append(findings, makeFinding(rule, ps.startTs, ps.seqs, strings.Join(ps.detail, " -> ")))
					continue // chain complete: do not keep
				}
				if rule.Sequence.WindowMs <= 0 || ev.Timestamp-ps.startTs <= rule.Sequence.WindowMs*1e6 {
					kept = append(kept, ps)
				}
			}
			st.pending = kept
		}
	}

	// Finalize threshold and simple rules.
	for i, rule := range e.rules {
		st := states[i]
		if rule.Threshold != nil {
			for pid, ts := range st.thr {
				if peak := maxInWindow(ts, rule.Threshold.WithinMs*1_000_000, rule.Threshold.Count); peak > 0 {
					findings = append(findings, Finding{
						RuleID:      rule.ID,
						RuleName:    rule.Name,
						Tactic:      rule.Tactic,
						Technique:   rule.Technique,
						Severity:    rule.Severity,
						Description: rule.Description,
						FirstSeen:   ts[0],
						Evidence:    fmt.Sprintf("pid %d produced %d matching events within %d ms", pid, peak, rule.Threshold.WithinMs),
					})
				}
			}
		}
		for pid, seqs := range st.simple {
			if len(seqs) == 0 {
				continue
			}
			findings = append(findings, Finding{
				RuleID:      rule.ID,
				RuleName:    rule.Name,
				Tactic:      rule.Tactic,
				Technique:   rule.Technique,
				Severity:    rule.Severity,
				Description: rule.Description,
				FirstSeen:   st.simpleTs[pid],
				Evidence:    fmt.Sprintf("pid %d: %d matching events (first seq %d)", pid, len(seqs), seqs[0]),
				EventSeqs:   seqs,
			})
		}
	}
	return findings
}

type pendingSeq struct {
	pid      uint32
	nextStep int
	startTs  int64
	seqs     []int64
	detail   []string
}

func makeFinding(r Rule, firstSeen int64, seqs []int64, evidence string) Finding {
	return Finding{
		RuleID:      r.ID,
		RuleName:    r.Name,
		Tactic:      r.Tactic,
		Technique:   r.Technique,
		Severity:    r.Severity,
		Description: r.Description,
		FirstSeen:   firstSeen,
		Evidence:    evidence,
		EventSeqs:   seqs,
	}
}

// ---------------------------------------------------------------------------
// matchers
// ---------------------------------------------------------------------------

func matchEvent(m Matcher, ev proto.BehaviorEvent) bool {
	if m.Category != "" && ev.Category != m.Category {
		return false
	}
	if m.API != "" && !strings.EqualFold(ev.API, m.API) {
		return false
	}
	if m.Action != "" && !strings.EqualFold(ev.Action, m.Action) {
		return false
	}
	if len(m.Values) == 0 && m.Value == "" {
		return true
	}
	fieldVal := fieldValue(m.Field, ev)
	if len(m.Values) > 0 {
		mode := strings.ToLower(m.Mode)
		if mode == "all" {
			for _, v := range m.Values {
				if !compare(m.Op, fieldVal, v) {
					return false
				}
			}
			return true
		}
		// default mode: any
		for _, v := range m.Values {
			if compare(m.Op, fieldVal, v) {
				return true
			}
		}
		return false
	}
	return compare(m.Op, fieldVal, m.Value)
}

func fieldValue(field string, ev proto.BehaviorEvent) string {
	switch strings.ToLower(field) {
	case "target":
		return ev.Target
	case "detail":
		return ev.Detail
	case "pname":
		return ev.ProcessName
	case "api":
		return ev.API
	case "action":
		return ev.Action
	case "category", "":
		return string(ev.Category)
	default:
		return ev.Detail
	}
}

func compare(op, a, b string) bool {
	switch strings.ToLower(op) {
	case "equals":
		return strings.EqualFold(a, b)
	case "prefix":
		return strings.HasPrefix(strings.ToLower(a), strings.ToLower(b))
	case "suffix":
		return strings.HasSuffix(strings.ToLower(a), strings.ToLower(b))
	case "regex":
		return getRegex(b).MatchString(a)
	case "contains", "":
		return strings.Contains(strings.ToLower(a), strings.ToLower(b))
	default:
		return strings.Contains(strings.ToLower(a), strings.ToLower(b))
	}
}

func evidence(ev proto.BehaviorEvent) string {
	s := ev.API
	if ev.Action != "" {
		s += "/" + ev.Action
	}
	if ev.Target != "" {
		s += " target=" + ev.Target
	}
	if ev.Detail != "" {
		s += " detail=" + ev.Detail
	}
	return s
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func sortEvents(evs []proto.BehaviorEvent) {
	// insertion-free stable sort by (timestamp, seq)
	for i := 1; i < len(evs); i++ {
		for j := i; j > 0; j-- {
			if evs[j].Timestamp < evs[j-1].Timestamp ||
				(evs[j].Timestamp == evs[j-1].Timestamp && evs[j].Seq < evs[j-1].Seq) {
				evs[j], evs[j-1] = evs[j-1], evs[j]
			} else {
				break
			}
		}
	}
}

// maxInWindow returns the largest number of timestamps that fall inside any
// window of width `windowMicros` (in microseconds) starting at one of the
// timestamps, or 0 if the required `need` count is never reached.
func maxInWindow(ts []int64, windowMicros int64, need int) int {
	best := 0
	for j := 0; j < len(ts); j++ {
		c := 0
		for k := j; k < len(ts); k++ {
			if float64(ts[k]-ts[j]) <= float64(windowMicros) {
				c++
			} else {
				break
			}
		}
		if c > best {
			best = c
		}
		if best >= need {
			return best
		}
	}
	if best >= need {
		return best
	}
	return 0
}

// regex cache ----------------------------------------------------------------

var (
	reMu    sync.Mutex
	reCache = map[string]*regexp.Regexp{}
)

func getRegex(pattern string) *regexp.Regexp {
	reMu.Lock()
	defer reMu.Unlock()
	if re, ok := reCache[pattern]; ok {
		return re
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		// Fall back to a never-matching regex for invalid patterns so a bad
		// rule cannot crash the engine.
		re = regexp.MustCompile(`$.^`)
	}
	reCache[pattern] = re
	return re
}

func compileMatchers(m Matcher) {
	if strings.EqualFold(m.Op, "regex") {
		getRegex(m.Value)
		for _, v := range m.Values {
			getRegex(v)
		}
	}
}
