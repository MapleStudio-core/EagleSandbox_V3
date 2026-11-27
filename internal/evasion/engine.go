// Package evasion implements EagleSandbox's anti-anti-sandbox capability.
//
// Where the IOA engine detects what malware *does* (injection, persistence,
// encryption), the evasion engine detects what malware *probes* — attempts to
// discover that it is running inside an analysis sandbox so it can stay dormant
// or behave benignly. Catching these probes is the "anti-anti-sandbox" half of
// the problem; the complementary "anti-detection" half is the envprofile
// package, which makes the environment look like an ordinary workstation so
// such probes fail in the first place.
//
// The engine below is original code. Its detections are modelled on publicly
// documented sandbox-evasion techniques and the MITRE ATT&CK "Virtualization /
// Sandbox Evasion" (T1497) and "Debugger Evasion" families — a public knowledge
// base. No detection logic, regex, thresholds, or wording were copied from any
// third-party sandbox, threat feed, or vendor product.
package evasion

import (
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/eaglesandbox/eaglesandbox/internal/envprofile"
	"github.com/eaglesandbox/eaglesandbox/internal/ioa"
	"github.com/eaglesandbox/eaglesandbox/internal/proto"
)

// Category classifies the kind of sandbox/analysis probe detected.
type Category string

const (
	CatVMCheck         Category = "vm_fingerprint"   // virtualization artifact probing
	CatDebuggerCheck   Category = "debugger_evasion" // debugger / breakpoints
	CatTimingEvasion   Category = "timing_evasion"   // sleep / clock stalls
	CatUserActivity    Category = "user_activity"    // human-presence checks
	CatAnalysisTool    Category = "analysis_tool"    // anti-analysis tooling probes
	CatHostFingerprint Category = "host_fingerprint" // BIOS/board/MAC/disk identification
	CatParentCheck     Category = "parent_process"   // unusual parent / ancestry
)

// DetectionRule is a declarative description of one sandbox-evasion probe.
type DetectionRule struct {
	ID                 string
	Name               string
	Tactic             string // MITRE tactic family
	Technique          string // MITRE technique id
	Severity           string // low|medium|high|critical
	Description        string
	Category           Category
	Match              ioa.Matcher   // reused declarative matcher (multi-field)
	Lineage            *LineageMatch // parent/child ancestry matcher (optional)
	RecommendedControl string        // recommended countermeasure to apply
}

// LineageMatch detects anomalous process ancestry. It is evaluated against
// process-creation events: the *parent* is the event's own process name (the
// caller that spawned the child) and the *child* is parsed from the executed
// image path in the event target. This catches, for example, an office reader
// or a browser spawning a shell / script interpreter — a classic
// anomaly that betray defence-evasion or execution-through-proxy intent.
type LineageMatch struct {
	// Parents lists parent image basenames that should trigger the rule.
	// Empty means "any parent".
	Parents []string
	// Children lists child image basenames that should trigger the rule.
	// Empty means "any child".
	Children []string
	// Mode is "any" (default, OR across the matched dimension) — retained for
	// symmetry with the matcher API; lineage matching is conjunctive across
	// Parents and Children dimensions.
	Mode string
}

// Finding is one evasion probe observed in the event stream.
type Finding struct {
	RuleID             string   `json:"rule_id"`
	RuleName           string   `json:"rule_name"`
	Tactic             string   `json:"tactic"`
	Technique          string   `json:"technique"`
	Category           Category `json:"category"`
	Severity           string   `json:"severity"`
	Description        string   `json:"description"`
	FirstSeen          int64    `json:"first_seen"`
	Evidence           string   `json:"evidence"`
	EventSeqs          []int64  `json:"event_seqs"`
	RecommendedControl string   `json:"recommended_control"`
}

// StealthPosture summarizes how well the prepared environment defeats the
// known catalog of sandbox-evasion checks. It is derived from the EnvProfile
// the agent was instructed to apply.
type StealthPosture struct {
	ProfileApplied   bool     `json:"profile_applied"`
	HostnameSpoofed  bool     `json:"hostname_spoofed"`
	MacSpoofed       bool     `json:"mac_spoofed"`
	BiosSpoofed      bool     `json:"bios_spoofed"`
	ProcessorSpoofed bool     `json:"processor_spoofed"`
	MouseSpoofed     bool     `json:"mouse_spoofed"`
	UptimeRealistic  bool     `json:"uptime_realistic"`
	ChecksDefeated   []string `json:"checks_defeated"`
	ChecksExposed    []string `json:"checks_exposed"`
	Score            int      `json:"score"` // 0-100, higher is stealthier
}

// Engine holds the active evasion rule set together with a pre-built matching
// index. The index turns the naive O(events x rules) scan into O(events x
// relevant-rules): every rule is placed into exactly one bucket at engine
// construction time, according to the most selective hard constraint its
// matcher carries —
//
//   - lineage rules  -> the lineage bucket (only process-creation events);
//   - matcher Category constraint -> the category bucket for that category;
//   - matcher API constraint (no category) -> the API bucket for that API;
//   - everything else -> the wildcard bucket (checked against every event).
//
// A rule's remaining constraints are still evaluated by the compiled matcher,
// so bucketing only prunes candidates and never changes match semantics.
type Engine struct {
	rules   []DetectionRule
	cats    map[proto.EventCategory][]*compiledRule
	apis    map[string][]*compiledRule
	wild    []*compiledRule
	lineage []*compiledRule
}

// NewEngine builds an engine from a rule set, pre-compiling regex operands and
// constructing the bucket index used by Scan.
func NewEngine(rules []DetectionRule) *Engine {
	e := &Engine{
		rules: rules,
		cats:  map[proto.EventCategory][]*compiledRule{},
		apis:  map[string][]*compiledRule{},
	}
	for i := range rules {
		c := compileRule(i, rules[i])
		switch {
		case c.rule.Lineage != nil:
			e.lineage = append(e.lineage, c)
		case c.rule.Match.Category != "":
			e.cats[c.rule.Match.Category] = append(e.cats[c.rule.Match.Category], c)
		case c.rule.Match.API != "":
			key := strings.ToLower(c.rule.Match.API)
			e.apis[key] = append(e.apis[key], c)
		default:
			e.wild = append(e.wild, c)
		}
	}
	return e
}

// Rules exposes the registered rule set (used for documentation/exports).
func (e *Engine) Rules() []DetectionRule { return e.rules }

// Scan evaluates every rule against the event stream and returns one Finding
// per triggered rule (accumulating all matching event sequences). Findings are
// emitted in rule-declaration order, identical to a naive full cross product.
func (e *Engine) Scan(events []proto.BehaviorEvent) []Finding {
	evs := append([]proto.BehaviorEvent(nil), events...)
	sortEvents(evs)

	hits := make([]*hitAcc, len(e.rules))
	for i := range e.rules {
		hits[i] = &hitAcc{}
	}

	for _, ev := range evs {
		// Lower-case the event's string fields exactly once per event and
		// reuse them across every candidate rule and every matcher field.
		lv := lowercaseEvent(ev)

		if bucket := e.cats[ev.Category]; len(bucket) > 0 {
			for _, c := range bucket {
				if c.match(ev, lv) {
					hits[c.idx].add(ev)
				}
			}
		}
		if len(e.apis) > 0 {
			if bucket := e.apis[lv.api]; len(bucket) > 0 {
				for _, c := range bucket {
					if c.match(ev, lv) {
						hits[c.idx].add(ev)
					}
				}
			}
		}
		for _, c := range e.wild {
			if c.match(ev, lv) {
				hits[c.idx].add(ev)
			}
		}
		if ev.Category == proto.CatProcess {
			for _, c := range e.lineage {
				if lineageHit(c.rule.Lineage, ev) {
					hits[c.idx].add(ev)
				}
			}
		}
	}

	var out []Finding
	for i, rule := range e.rules {
		a := hits[i]
		if len(a.seqs) == 0 {
			continue
		}
		ev := a.evidence[0]
		if len(a.evidence) > 1 {
			ev = a.evidence[0] + " (+ " + itoa(len(a.evidence)-1) + " more)"
		}
		out = append(out, Finding{
			RuleID:             rule.ID,
			RuleName:           rule.Name,
			Tactic:             rule.Tactic,
			Technique:          rule.Technique,
			Category:           rule.Category,
			Severity:           rule.Severity,
			Description:        rule.Description,
			FirstSeen:          a.first,
			Evidence:           ev,
			EventSeqs:          a.seqs,
			RecommendedControl: rule.RecommendedControl,
		})
	}
	return out
}

// hitAcc accumulates the per-rule match state during one Scan.
type hitAcc struct {
	seqs     []int64
	first    int64
	evidence []string
}

func (a *hitAcc) add(ev proto.BehaviorEvent) {
	if len(a.seqs) == 0 {
		a.first = ev.Timestamp
	}
	a.seqs = append(a.seqs, ev.Seq)
	a.evidence = append(a.evidence, evEvidence(ev))
}

// ---------------------------------------------------------------------------
// compiled rules (build-time operand lowering + regex pre-compilation)
// ---------------------------------------------------------------------------

// compiledRule is a DetectionRule with its matcher operands prepared for fast
// per-event evaluation: operands are lower-cased once at build time (for the
// case-insensitive contains/prefix/suffix ops) and regex operands are
// pre-compiled via the shared compileRegex cache.
type compiledRule struct {
	idx      int
	rule     DetectionRule
	op       string // lower-cased Matcher.Op
	field    string // lower-cased Matcher.Field
	category proto.EventCategory
	api      string           // lower-cased Matcher.API constraint ("" = unconstrained)
	action   string           // lower-cased Matcher.Action constraint ("" = unconstrained)
	multi    bool             // true when Values drove the operand list
	all      bool             // true when Mode == "all" across Values
	operands []string         // operands as authored (equals/regex use these)
	lowered  []string         // lower-cased operands (contains/prefix/suffix)
	regexes  []*regexp.Regexp // compiled regex per operand; nil = never matches
}

func compileRule(idx int, r DetectionRule) *compiledRule {
	c := &compiledRule{
		idx:      idx,
		rule:     r,
		op:       strings.ToLower(r.Match.Op),
		field:    strings.ToLower(r.Match.Field),
		category: r.Match.Category,
		api:      strings.ToLower(r.Match.API),
		action:   strings.ToLower(r.Match.Action),
	}
	if len(r.Match.Values) > 0 {
		c.operands = append(c.operands, r.Match.Values...)
		c.multi = true
		c.all = strings.ToLower(r.Match.Mode) == "all"
	} else if r.Match.Value != "" {
		c.operands = append(c.operands, r.Match.Value)
	}
	c.lowered = make([]string, len(c.operands))
	if c.op == "regex" {
		c.regexes = make([]*regexp.Regexp, len(c.operands))
	}
	for i, v := range c.operands {
		c.lowered[i] = strings.ToLower(v)
		if c.op == "regex" {
			// A bad pattern never matches rather than crashing the engine —
			// identical to the lazy compileRegex path in evCompare.
			if re, err := compileRegex(v); err == nil {
				c.regexes[i] = re
			}
		}
	}
	return c
}

// match evaluates the compiled matcher against one event, given both the
// original event (regex operands are case-sensitive) and the per-event
// lower-cased view (used by the case-insensitive string ops).
func (c *compiledRule) match(ev proto.BehaviorEvent, lv lowerEvent) bool {
	if c.category != "" && ev.Category != c.category {
		return false
	}
	if c.api != "" && lv.api != c.api {
		return false
	}
	if c.action != "" && lv.action != c.action {
		return false
	}
	if len(c.operands) == 0 {
		return true
	}
	if c.field != "" {
		orig, low := eventFieldPair(c.field, ev, lv)
		return c.test(orig, low)
	}
	// No explicit field: probe every relevant field (same order as evMatch).
	pairs := [...]struct{ orig, low string }{
		{ev.Target, lv.target},
		{ev.Detail, lv.detail},
		{ev.API, lv.api},
		{ev.ProcessName, lv.pname},
		{ev.Action, lv.action},
	}
	for _, p := range pairs {
		if c.test(p.orig, p.low) {
			return true
		}
	}
	return false
}

// test applies the operand list (any/all mode) to one field value pair.
func (c *compiledRule) test(orig, low string) bool {
	if c.multi && c.all {
		for i := range c.operands {
			if !c.cmp(i, orig, low) {
				return false
			}
		}
		return true
	}
	for i := range c.operands {
		if c.cmp(i, orig, low) {
			return true
		}
	}
	return false
}

// cmp evaluates one operand against one field value pair.
func (c *compiledRule) cmp(i int, orig, low string) bool {
	switch c.op {
	case "equals":
		return strings.EqualFold(orig, c.operands[i])
	case "prefix":
		return strings.HasPrefix(low, c.lowered[i])
	case "suffix":
		return strings.HasSuffix(low, c.lowered[i])
	case "regex":
		re := c.regexes[i]
		return re != nil && re.MatchString(orig)
	default: // "contains", "", and any unknown op fall back to contains
		return strings.Contains(low, c.lowered[i])
	}
}

// lowerEvent is the per-event lower-cased view of the string fields the
// matchers probe.
type lowerEvent struct {
	api    string
	action string
	target string
	detail string
	pname  string
}

func lowercaseEvent(ev proto.BehaviorEvent) lowerEvent {
	return lowerEvent{
		api:    strings.ToLower(ev.API),
		action: strings.ToLower(ev.Action),
		target: strings.ToLower(ev.Target),
		detail: strings.ToLower(ev.Detail),
		pname:  strings.ToLower(ev.ProcessName),
	}
}

// eventFieldPair returns (original, lower-cased) for the named field, using
// the same field selection (and default-to-detail fallback) as fieldOf.
func eventFieldPair(field string, ev proto.BehaviorEvent, lv lowerEvent) (string, string) {
	switch field {
	case "target":
		return ev.Target, lv.target
	case "detail":
		return ev.Detail, lv.detail
	case "pname":
		return ev.ProcessName, lv.pname
	case "api":
		return ev.API, lv.api
	case "action":
		return ev.Action, lv.action
	default:
		return ev.Detail, lv.detail
	}
}

// Assess computes the stealth posture from the environment profile the agent
// was told to apply. It answers: against the catalog of well-known evasion
// checks, which ones does this prepared environment defeat?
func Assess(p *proto.EnvProfile) StealthPosture {
	pos := StealthPosture{}
	if p == nil {
		pos.ChecksExposed = append(pos.ChecksExposed, "no environment profile generated")
		return pos
	}
	pos.ProfileApplied = true
	pos.HostnameSpoofed = !strings.Contains(strings.ToUpper(p.Hostname), "ANALYSIS") &&
		!strings.HasPrefix(strings.ToUpper(p.Hostname), "WIN-")
	pos.MacSpoofed = !isVirtMAC(p.MacAddress)
	pos.BiosSpoofed = !isVirtIdent(p.BiosVendor) && !isVirtIdent(p.BoardVendor)
	pos.ProcessorSpoofed = p.LogicalProcessors >= 2
	pos.MouseSpoofed = p.MousePresent
	pos.UptimeRealistic = p.UptimeSeconds >= 3600

	if pos.HostnameSpoofed {
		pos.ChecksDefeated = append(pos.ChecksDefeated, "hostname-based sandbox naming")
	} else {
		pos.ChecksExposed = append(pos.ChecksExposed, "default/analysis hostname")
	}
	if pos.MacSpoofed {
		pos.ChecksDefeated = append(pos.ChecksDefeated, "MAC OUI virtualization vendor")
	} else {
		pos.ChecksExposed = append(pos.ChecksExposed, "virtualization MAC OUI")
	}
	if pos.BiosSpoofed {
		pos.ChecksDefeated = append(pos.ChecksDefeated, "BIOS/board virtualization strings")
	} else {
		pos.ChecksExposed = append(pos.ChecksExposed, "virtualization BIOS/board strings")
	}
	if pos.ProcessorSpoofed {
		pos.ChecksDefeated = append(pos.ChecksDefeated, "low logical-processor count")
	} else {
		pos.ChecksExposed = append(pos.ChecksExposed, "single/logical-core count")
	}
	if pos.MouseSpoofed {
		pos.ChecksDefeated = append(pos.ChecksDefeated, "missing mouse / user input")
	} else {
		pos.ChecksExposed = append(pos.ChecksExposed, "absent mouse/keyboard")
	}
	if pos.UptimeRealistic {
		pos.ChecksDefeated = append(pos.ChecksDefeated, "fresh-boot / zero uptime")
	} else {
		pos.ChecksExposed = append(pos.ChecksExposed, "near-zero uptime")
	}

	total := 7
	defeated := 0
	if pos.HostnameSpoofed {
		defeated++
	}
	if pos.MacSpoofed {
		defeated++
	}
	if pos.BiosSpoofed {
		defeated++
	}
	if pos.ProcessorSpoofed {
		defeated++
	}
	if pos.MouseSpoofed {
		defeated++
	}
	if pos.UptimeRealistic {
		defeated++
	}
	// profile application itself counts as one control
	defeated++
	pos.Score = defeated * 100 / total
	return pos
}

// ---------------------------------------------------------------------------
// matching helpers (multi-field, so the probe is caught wherever it appears)
// ---------------------------------------------------------------------------

// evMatch is the reference (un-indexed) matcher. Scan uses the compiled
// bucketed path above; evMatch is retained as the semantic oracle the indexed
// path is tested against, and for one-off ad-hoc matching by callers.
func evMatch(m ioa.Matcher, ev proto.BehaviorEvent) bool {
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
	test := func(s string) bool {
		if len(m.Values) > 0 {
			mode := strings.ToLower(m.Mode)
			if mode == "all" {
				for _, v := range m.Values {
					if !evCompare(m.Op, s, v) {
						return false
					}
				}
				return true
			}
			for _, v := range m.Values {
				if evCompare(m.Op, s, v) {
					return true
				}
			}
			return false
		}
		return evCompare(m.Op, s, m.Value)
	}
	if m.Field != "" {
		return test(fieldOf(m.Field, ev))
	}
	// No explicit field: probe every relevant field.
	for _, f := range []string{ev.Target, ev.Detail, ev.API, ev.ProcessName, ev.Action} {
		if test(f) {
			return true
		}
	}
	return false
}

func fieldOf(field string, ev proto.BehaviorEvent) string {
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
	default:
		return ev.Detail
	}
}

func evCompare(op, a, b string) bool {
	switch strings.ToLower(op) {
	case "equals":
		return strings.EqualFold(a, b)
	case "prefix":
		return strings.HasPrefix(strings.ToLower(a), strings.ToLower(b))
	case "suffix":
		return strings.HasSuffix(strings.ToLower(a), strings.ToLower(b))
	case "regex":
		// regex operands are pre-validated by the rule author; a bad pattern
		// simply never matches rather than crashing the engine.
		re, err := compileRegex(b)
		if err != nil {
			return false
		}
		return re.MatchString(a)
	case "contains", "":
		return strings.Contains(strings.ToLower(a), strings.ToLower(b))
	default:
		return strings.Contains(strings.ToLower(a), strings.ToLower(b))
	}
}

func evEvidence(ev proto.BehaviorEvent) string {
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

func sortEvents(evs []proto.BehaviorEvent) {
	// Stable (timestamp, seq) ordering: events with identical keys keep their
	// input order, exactly like the previous insertion sort but in O(n log n).
	sort.SliceStable(evs, func(i, j int) bool {
		if evs[i].Timestamp != evs[j].Timestamp {
			return evs[i].Timestamp < evs[j].Timestamp
		}
		return evs[i].Seq < evs[j].Seq
	})
}

// ---------------------------------------------------------------------------
// lineage (anomalous parent / ancestry) helpers
// ---------------------------------------------------------------------------

// baseName returns the lower-cased file name of a path or command line token.
func baseName(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Trim(s, `"`)
	if i := strings.LastIndexAny(s, `\/`); i >= 0 {
		s = s[i+1:]
	}
	return strings.ToLower(s)
}

// childImage extracts the executed child image basename from a process-create
// target, which may be a quoted full path followed by arguments.
func childImage(target string) string {
	t := strings.TrimSpace(target)
	t = strings.Trim(t, `"`)
	if t == "" {
		return ""
	}
	// Split off arguments at the first whitespace that follows an executable
	// extension; fall back to the first whitespace.
	end := len(t)
	for i := 0; i < len(t); i++ {
		if t[i] == ' ' && strings.HasSuffix(strings.ToLower(t[:i]), ".exe") {
			end = i
			break
		}
	}
	tok := t[:end]
	return baseName(tok)
}

// lineageHit evaluates a LineageMatch against a process-creation event.
func lineageHit(l *LineageMatch, ev proto.BehaviorEvent) bool {
	if ev.Category != proto.CatProcess {
		return false
	}
	if !strings.EqualFold(ev.Action, "create") {
		return false
	}
	parent := baseName(ev.ProcessName)
	child := childImage(ev.Target)

	if len(l.Parents) > 0 {
		ok := false
		for _, p := range l.Parents {
			if strings.EqualFold(parent, strings.ToLower(p)) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(l.Children) > 0 {
		ok := false
		for _, c := range l.Children {
			if strings.EqualFold(child, strings.ToLower(c)) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// ---------------------------------------------------------------------------
// regex cache + virtualization identification helpers
// ---------------------------------------------------------------------------

var (
	reMu    sync.Mutex
	reCache = map[string]*regexp.Regexp{}
)

// compileRegex compiles (and caches) one regex operand. NewEngine calls it at
// rule-build time so the per-event matching path never compiles anything.
func compileRegex(pattern string) (*regexp.Regexp, error) {
	reMu.Lock()
	defer reMu.Unlock()
	if re, ok := reCache[pattern]; ok {
		return re, nil
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	reCache[pattern] = re
	return re, nil
}

// isVirtMAC reports whether a MAC address leaks a virtualization vendor OUI.
func isVirtMAC(mac string) bool { return envprofile.IsVirtualizationOUI(mac) }

// isVirtIdent reports whether a hardware identifier string betrays a
// virtualization platform.
func isVirtIdent(s string) bool { return envprofile.LooksVirtualized(s) }
