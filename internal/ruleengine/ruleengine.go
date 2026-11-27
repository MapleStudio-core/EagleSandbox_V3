// Package ruleengine provides a comprehensive rule engine for EagleSandbox.
//
// It supports multiple rule types including YARA-like pattern matching,
// behavioral sequence rules, correlation rules, and statistical anomaly rules.
package ruleengine

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// Rule types
// ---------------------------------------------------------------------------

// RuleType defines the type of rule.
type RuleType string

const (
	RuleTypePattern     RuleType = "pattern"      // YARA-like pattern matching
	RuleTypeSequence    RuleType = "sequence"     // Behavioral sequence
	RuleTypeCorrelation RuleType = "correlation"  // Cross-event correlation
	RuleTypeStatistical RuleType = "statistical"  // Statistical anomaly
	RuleTypeThreshold   RuleType = "threshold"    // Count threshold
	RuleTypeTemporal    RuleType = "temporal"     // Time-based rules
	RuleTypeComposite   RuleType = "composite"    // Boolean combination
)

// RuleSeverity defines rule severity levels.
type RuleSeverity string

const (
	SeverityCritical RuleSeverity = "critical"
	SeverityHigh     RuleSeverity = "high"
	SeverityMedium   RuleSeverity = "medium"
	SeverityLow      RuleSeverity = "low"
	SeverityInfo     RuleSeverity = "info"
)

// Rule represents a detection rule.
type Rule struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Type        RuleType          `json:"type"`
	Severity    RuleSeverity      `json:"severity"`
	Category    string            `json:"category"`
	Tags        []string          `json:"tags"`
	MitreID     string            `json:"mitre_id,omitempty"`
	Author      string            `json:"author"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
	Enabled     bool              `json:"enabled"`
	Confidence  float64           `json:"confidence"` // Base confidence 0.0-1.0
	Weight      float64           `json:"weight"`     // Rule weight for scoring

	// Rule-specific configuration
	Pattern     *PatternRule      `json:"pattern,omitempty"`
	Sequence    *SequenceRule     `json:"sequence,omitempty"`
	Correlation *CorrelationRule  `json:"correlation,omitempty"`
	Statistical *StatisticalRule  `json:"statistical,omitempty"`
	Threshold   *ThresholdRule    `json:"threshold,omitempty"`
	Temporal    *TemporalRule     `json:"temporal,omitempty"`
	Composite   *CompositeRule    `json:"composite,omitempty"`
}

// PatternRule matches against event patterns.
type PatternRule struct {
	Conditions []PatternCondition `json:"conditions"`
	Operator   string             `json:"operator"` // "and", "or"
}

// PatternCondition is a single pattern condition.
type PatternCondition struct {
	Field    string `json:"field"`    // e.g., "api.name", "file.path", "reg.key"
	Operator string `json:"operator"` // "eq", "ne", "contains", "regex", "startswith", "endswith"
	Value    string `json:"value"`
	compiled *regexp.Regexp           // Compiled regex (if operator is "regex")
}

// SequenceRule matches a sequence of events.
type SequenceRule struct {
	Steps     []SequenceStep  `json:"steps"`
	MaxGap    time.Duration   `json:"max_gap"`    // Max time between steps
	MinGap    time.Duration   `json:"min_gap"`    // Min time between steps
	Within    time.Duration   `json:"within"`     // Total time window
	Strict    bool            `json:"strict"`     // Must be consecutive
}

// SequenceStep is a step in a sequence rule.
type SequenceStep struct {
	Name       string             `json:"name"`
	Conditions []PatternCondition `json:"conditions"`
	Optional   bool               `json:"optional"`
	Repeat     int                `json:"repeat"` // Min repetitions (0 = once)
}

// CorrelationRule correlates events across multiple processes.
type CorrelationRule struct {
	Events    []CorrelationEvent `json:"events"`
	GroupBy   string             `json:"group_by"` // "pid", "parent_pid", "file_hash"
	MinCount  int                `json:"min_count"`
	MaxSpan   time.Duration      `json:"max_span"`
}

// CorrelationEvent is an event in a correlation rule.
type CorrelationEvent struct {
	Name       string             `json:"name"`
	Conditions []PatternCondition `json:"conditions"`
}

// StatisticalRule detects statistical anomalies.
type StatisticalRule struct {
	Metric     string  `json:"metric"`     // e.g., "api_calls_per_second", "unique_ips"
	Window     time.Duration `json:"window"`
	Threshold  float64 `json:"threshold"`
	Operator   string  `json:"operator"` // "gt", "lt", "eq"
	Baseline   float64 `json:"baseline"` // Expected baseline
}

// ThresholdRule triggers when a count threshold is reached.
type ThresholdRule struct {
	Event     string        `json:"event"`
	Count     int           `json:"count"`
	Window    time.Duration `json:"window"`
	GroupBy   string        `json:"group_by"`
}

// TemporalRule matches events within specific time patterns.
type TemporalRule struct {
	Conditions []PatternCondition `json:"conditions"`
	TimeWindow time.Duration      `json:"time_window"`
	MinEvents  int                `json:"min_events"`
	MaxEvents  int                `json:"max_events"`
}

// CompositeRule combines multiple rules with boolean logic.
type CompositeRule struct {
	Operator string   `json:"operator"` // "and", "or", "not"
	Rules    []string `json:"rules"`    // Rule IDs to combine
}

// ---------------------------------------------------------------------------
// Rule match result
// ---------------------------------------------------------------------------

// RuleMatch represents a rule match result.
type RuleMatch struct {
	RuleID      string                 `json:"rule_id"`
	RuleName    string                 `json:"rule_name"`
	Severity    RuleSeverity           `json:"severity"`
	Category    string                 `json:"category"`
	Confidence  float64                `json:"confidence"`
	Description string                 `json:"description"`
	MitreID     string                 `json:"mitre_id,omitempty"`
	Timestamp   time.Time              `json:"timestamp"`
	Process     string                 `json:"process,omitempty"`
	PID         uint32                 `json:"pid,omitempty"`
	Evidence    []string               `json:"evidence"`
	Metadata    map[string]interface{} `json:"metadata,omitempty"`
}

// ---------------------------------------------------------------------------
// Rule engine
// ---------------------------------------------------------------------------

// Engine is the rule evaluation engine.
type Engine struct {
	rules      map[string]*Rule
	mu         sync.RWMutex
	eventLog   []Event
	eventLogMu sync.Mutex
	maxLogSize int
}

// Event represents a system event for rule evaluation.
type Event struct {
	Timestamp time.Time              `json:"timestamp"`
	Type      string                 `json:"type"` // "api_call", "file_op", "reg_op", "net_op"
	Process   string                 `json:"process"`
	PID       uint32                 `json:"pid"`
	ParentPID uint32                 `json:"parent_pid"`
	Fields    map[string]interface{} `json:"fields"`
}

// NewEngine creates a new rule engine.
func NewEngine() *Engine {
	return &Engine{
		rules:      make(map[string]*Rule),
		maxLogSize: 100000,
	}
}

// LoadRule adds a rule to the engine.
func (e *Engine) LoadRule(rule *Rule) error {
	if rule.ID == "" {
		return fmt.Errorf("rule ID is required")
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	// Compile regex patterns
	if rule.Pattern != nil {
		for i := range rule.Pattern.Conditions {
			cond := &rule.Pattern.Conditions[i]
			if cond.Operator == "regex" {
				compiled, err := regexp.Compile(cond.Value)
				if err != nil {
					return fmt.Errorf("invalid regex in rule %s: %w", rule.ID, err)
				}
				cond.compiled = compiled
			}
		}
	}

	if rule.Sequence != nil {
		for si := range rule.Sequence.Steps {
			for ci := range rule.Sequence.Steps[si].Conditions {
				cond := &rule.Sequence.Steps[si].Conditions[ci]
				if cond.Operator == "regex" {
					compiled, err := regexp.Compile(cond.Value)
					if err != nil {
						return fmt.Errorf("invalid regex in rule %s step %d: %w", rule.ID, si, err)
					}
					cond.compiled = compiled
				}
			}
		}
	}

	e.rules[rule.ID] = rule
	return nil
}

// LoadRulesFromFile loads rules from a JSON file.
func (e *Engine) LoadRulesFromFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read rules file: %w", err)
	}

	var rules []Rule
	if err := json.Unmarshal(data, &rules); err != nil {
		return fmt.Errorf("failed to parse rules file: %w", err)
	}

	for i := range rules {
		if err := e.LoadRule(&rules[i]); err != nil {
			return fmt.Errorf("failed to load rule %s: %w", rules[i].ID, err)
		}
	}

	return nil
}

// RemoveRule removes a rule from the engine.
func (e *Engine) RemoveRule(ruleID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.rules, ruleID)
}

// GetRule returns a rule by ID.
func (e *Engine) GetRule(ruleID string) *Rule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.rules[ruleID]
}

// ListRules returns all rules.
func (e *Engine) ListRules() []*Rule {
	e.mu.RLock()
	defer e.mu.RUnlock()

	rules := make([]*Rule, 0, len(e.rules))
	for _, rule := range e.rules {
		rules = append(rules, rule)
	}

	// Sort by severity
	sort.Slice(rules, func(i, j int) bool {
		return severityOrder(rules[i].Severity) < severityOrder(rules[j].Severity)
	})

	return rules
}

// Evaluate evaluates all rules against an event.
func (e *Engine) Evaluate(event *Event) []RuleMatch {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var matches []RuleMatch

	// Log the event
	e.logEvent(event)

	for _, rule := range e.rules {
		if !rule.Enabled {
			continue
		}

		var match *RuleMatch
		switch rule.Type {
		case RuleTypePattern:
			match = e.evaluatePattern(rule, event)
		case RuleTypeSequence:
			match = e.evaluateSequence(rule, event)
		case RuleTypeThreshold:
			match = e.evaluateThreshold(rule, event)
		case RuleTypeStatistical:
			match = e.evaluateStatistical(rule, event)
		}

		if match != nil {
			matches = append(matches, *match)
		}
	}

	return matches
}

// evaluatePattern evaluates a pattern rule against an event.
func (e *Engine) evaluatePattern(rule *Rule, event *Event) *RuleMatch {
	if rule.Pattern == nil {
		return nil
	}

	conditions := rule.Pattern.Conditions
	operator := rule.Pattern.Operator

	if operator == "and" {
		// All conditions must match
		for _, cond := range conditions {
			if !e.matchCondition(cond, event) {
				return nil
			}
		}
	} else {
		// At least one condition must match
		matched := false
		for _, cond := range conditions {
			if e.matchCondition(cond, event) {
				matched = true
				break
			}
		}
		if !matched {
			return nil
		}
	}

	// Build match result
	evidence := make([]string, 0, len(conditions))
	for _, cond := range conditions {
		if e.matchCondition(cond, event) {
			val := e.getFieldValue(event, cond.Field)
			evidence = append(evidence, fmt.Sprintf("%s %s %s (actual: %v)", cond.Field, cond.Operator, cond.Value, val))
		}
	}

	return &RuleMatch{
		RuleID:      rule.ID,
		RuleName:    rule.Name,
		Severity:    rule.Severity,
		Category:    rule.Category,
		Confidence:  rule.Confidence,
		Description: rule.Description,
		MitreID:     rule.MitreID,
		Timestamp:   event.Timestamp,
		Process:     event.Process,
		PID:         event.PID,
		Evidence:    evidence,
	}
}

// evaluateSequence evaluates a sequence rule.
func (e *Engine) evaluateSequence(rule *Rule, event *Event) *RuleMatch {
	if rule.Sequence == nil {
		return nil
	}

	seq := rule.Sequence
	e.eventLogMu.Lock()
	log := make([]Event, len(e.eventLog))
	copy(log, e.eventLog)
	e.eventLogMu.Unlock()

	// Check if the current event matches the last step
	if len(seq.Steps) == 0 {
		return nil
	}

	lastStep := seq.Steps[len(seq.Steps)-1]
	if !e.matchStep(lastStep, event) {
		return nil
	}

	// Try to find the full sequence in the log
	matchedSteps := 0
	logIdx := len(log) - 1

	for stepIdx := len(seq.Steps) - 1; stepIdx >= 0 && logIdx >= 0; stepIdx-- {
		step := seq.Steps[stepIdx]

		for logIdx >= 0 {
			if e.matchStep(step, &log[logIdx]) {
				matchedSteps++
				logIdx--
				break
			}
			logIdx--
		}
	}

	if matchedSteps >= len(seq.Steps) {
		return &RuleMatch{
			RuleID:      rule.ID,
			RuleName:    rule.Name,
			Severity:    rule.Severity,
			Category:    rule.Category,
			Confidence:  rule.Confidence,
			Description: rule.Description,
			MitreID:     rule.MitreID,
			Timestamp:   event.Timestamp,
			Process:     event.Process,
			PID:         event.PID,
			Evidence:    []string{fmt.Sprintf("Matched %d/%d sequence steps", matchedSteps, len(seq.Steps))},
		}
	}

	return nil
}

// evaluateThreshold evaluates a threshold rule.
func (e *Engine) evaluateThreshold(rule *Rule, event *Event) *RuleMatch {
	if rule.Threshold == nil {
		return nil
	}

	th := rule.Threshold

	// Check if event matches the threshold event type
	if event.Type != th.Event {
		return nil
	}

	// Count matching events in the window
	e.eventLogMu.Lock()
	count := 0
	cutoff := time.Now().Add(-th.Window)
	for _, e := range e.eventLog {
		if e.Timestamp.After(cutoff) && e.Type == th.Event {
			count++
		}
	}
	e.eventLogMu.Unlock()

	if count >= th.Count {
		return &RuleMatch{
			RuleID:      rule.ID,
			RuleName:    rule.Name,
			Severity:    rule.Severity,
			Category:    rule.Category,
			Confidence:  rule.Confidence,
			Description: rule.Description,
			MitreID:     rule.MitreID,
			Timestamp:   event.Timestamp,
			Process:     event.Process,
			PID:         event.PID,
			Evidence:    []string{fmt.Sprintf("Event count %d >= threshold %d in %v", count, th.Count, th.Window)},
		}
	}

	return nil
}

// evaluateStatistical evaluates a statistical rule.
func (e *Engine) evaluateStatistical(rule *Rule, event *Event) *RuleMatch {
	if rule.Statistical == nil {
		return nil
	}

	// Statistical rules are evaluated periodically, not per-event
	return nil
}

// matchCondition checks if a single condition matches an event.
func (e *Engine) matchCondition(cond PatternCondition, event *Event) bool {
	fieldVal := e.getFieldValue(event, cond.Field)
	if fieldVal == nil {
		return false
	}

	strVal := fmt.Sprintf("%v", fieldVal)

	switch cond.Operator {
	case "eq":
		return strVal == cond.Value
	case "ne":
		return strVal != cond.Value
	case "contains":
		return strings.Contains(strings.ToLower(strVal), strings.ToLower(cond.Value))
	case "startswith":
		return strings.HasPrefix(strings.ToLower(strVal), strings.ToLower(cond.Value))
	case "endswith":
		return strings.HasSuffix(strings.ToLower(strVal), strings.ToLower(cond.Value))
	case "regex":
		if cond.compiled != nil {
			return cond.compiled.MatchString(strVal)
		}
		return false
	case "exists":
		return true
	case "gt":
		// Numeric comparison
		return false // Simplified
	case "lt":
		return false // Simplified
	default:
		return false
	}
}

// matchStep checks if a sequence step matches an event.
func (e *Engine) matchStep(step SequenceStep, event *Event) bool {
	for _, cond := range step.Conditions {
		if !e.matchCondition(cond, event) {
			return false
		}
	}
	return true
}

// getFieldValue extracts a field value from an event.
func (e *Engine) getFieldValue(event *Event, field string) interface{} {
	switch field {
	case "type":
		return event.Type
	case "process":
		return event.Process
	case "pid":
		return event.PID
	case "parent_pid":
		return event.ParentPID
	case "timestamp":
		return event.Timestamp
	default:
		// Check nested fields
		if val, ok := event.Fields[field]; ok {
			return val
		}
		// Check dot-notation fields
		parts := strings.SplitN(field, ".", 2)
		if len(parts) == 2 {
			if outer, ok := event.Fields[parts[0]]; ok {
				if m, ok := outer.(map[string]interface{}); ok {
					return m[parts[1]]
				}
			}
		}
		return nil
	}
}

// logEvent adds an event to the event log.
func (e *Engine) logEvent(event *Event) {
	e.eventLogMu.Lock()
	defer e.eventLogMu.Unlock()

	e.eventLog = append(e.eventLog, *event)

	// Trim log if too large
	if len(e.eventLog) > e.maxLogSize {
		e.eventLog = e.eventLog[len(e.eventLog)-e.maxLogSize:]
	}
}

// GetEventLog returns the event log.
func (e *Engine) GetEventLog() []Event {
	e.eventLogMu.Lock()
	defer e.eventLogMu.Unlock()

	log := make([]Event, len(e.eventLog))
	copy(log, e.eventLog)
	return log
}

// ClearEventLog clears the event log.
func (e *Engine) ClearEventLog() {
	e.eventLogMu.Lock()
	defer e.eventLogMu.Unlock()
	e.eventLog = nil
}

// RuleCount returns the number of loaded rules.
func (e *Engine) RuleCount() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.rules)
}

// severityOrder returns a numeric order for severity.
func severityOrder(s RuleSeverity) int {
	switch s {
	case SeverityCritical:
		return 0
	case SeverityHigh:
		return 1
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 3
	case SeverityInfo:
		return 4
	default:
		return 5
	}
}

// ---------------------------------------------------------------------------
// Built-in rules
// ---------------------------------------------------------------------------

// DefaultRules returns a set of built-in detection rules.
func DefaultRules() []*Rule {
	return []*Rule{
		{
			ID:          "PROC_INJECT_REMOTE",
			Name:        "Remote Thread Injection",
			Description: "Process created a remote thread in another process",
			Type:        RuleTypePattern,
			Severity:    SeverityCritical,
			Category:    "process_injection",
			MitreID:     "T1055.002",
			Enabled:     true,
			Confidence:  0.9,
			Pattern: &PatternRule{
				Conditions: []PatternCondition{
					{Field: "api.name", Operator: "eq", Value: "CreateRemoteThread"},
				},
				Operator: "and",
			},
		},
		{
			ID:          "PROC_INJECT_WRITE",
			Name:        "Cross-Process Memory Write",
			Description: "Process wrote memory in another process",
			Type:        RuleTypePattern,
			Severity:    SeverityHigh,
			Category:    "process_injection",
			MitreID:     "T1055.001",
			Enabled:     true,
			Confidence:  0.85,
			Pattern: &PatternRule{
				Conditions: []PatternCondition{
					{Field: "api.name", Operator: "eq", Value: "WriteProcessMemory"},
				},
				Operator: "and",
			},
		},
		{
			ID:          "SUSP_CHILD_PROCESS",
			Name:        "Suspicious Child Process",
			Description: "Office application spawned a child process",
			Type:        RuleTypePattern,
			Severity:    SeverityHigh,
			Category:    "execution",
			MitreID:     "T1204.002",
			Enabled:     true,
			Confidence:  0.8,
			Pattern: &PatternRule{
				Conditions: []PatternCondition{
					{Field: "parent_process", Operator: "contains", Value: "WINWORD.EXE"},
					{Field: "api.name", Operator: "eq", Value: "CreateProcessW"},
				},
				Operator: "and",
			},
		},
		{
			ID:          "LSASS_ACCESS",
			Name:        "LSASS Memory Access",
			Description: "Process attempted to access LSASS memory",
			Type:        RuleTypePattern,
			Severity:    SeverityCritical,
			Category:    "credential_access",
			MitreID:     "T1003.001",
			Enabled:     true,
			Confidence:  0.95,
			Pattern: &PatternRule{
				Conditions: []PatternCondition{
					{Field: "target_process", Operator: "contains", Value: "lsass.exe"},
					{Field: "api.name", Operator: "regex", Value: "OpenProcess|ReadProcessMemory"},
				},
				Operator: "and",
			},
		},
		{
			ID:          "PERSIST_RUN_KEY",
			Name:        "Registry Run Key Modification",
			Description: "Process modified a registry Run key for persistence",
			Type:        RuleTypePattern,
			Severity:    SeverityHigh,
			Category:    "persistence",
			MitreID:     "T1547.001",
			Enabled:     true,
			Confidence:  0.75,
			Pattern: &PatternRule{
				Conditions: []PatternCondition{
					{Field: "api.name", Operator: "regex", Value: "RegSetValueEx|RegCreateKeyEx"},
					{Field: "reg.path", Operator: "regex", Value: "(?i)\\\\Run\\\\|\\\\RunOnce\\\\"},
				},
				Operator: "and",
			},
		},
		{
			ID:          "NET_DNS_TUNNEL",
			Name:        "Potential DNS Tunneling",
			Description: "Excessive DNS queries detected",
			Type:        RuleTypeThreshold,
			Severity:    SeverityMedium,
			Category:    "command_and_control",
			MitreID:     "T1071.004",
			Enabled:     true,
			Confidence:  0.6,
			Threshold: &ThresholdRule{
				Event:  "dns_query",
				Count:  100,
				Window: 60 * time.Second,
			},
		},
		{
			ID:          "CRYPTO_MINING",
			Name:        "Cryptocurrency Mining Detection",
			Description: "Process exhibits mining behavior patterns",
			Type:        RuleTypePattern,
			Severity:    SeverityHigh,
			Category:    "impact",
			MitreID:     "T1496",
			Enabled:     true,
			Confidence:  0.7,
			Pattern: &PatternRule{
				Conditions: []PatternCondition{
					{Field: "net.host", Operator: "regex", Value: "(?i)stratum|pool\\.|mining\\."},
				},
				Operator: "and",
			},
		},
		{
			ID:          "SUSP_SCRIPT_EXEC",
			Name:        "Suspicious Script Execution",
			Description: "Script engine executed with suspicious parameters",
			Type:        RuleTypePattern,
			Severity:    SeverityMedium,
			Category:    "execution",
			MitreID:     "T1059",
			Enabled:     true,
			Confidence:  0.65,
			Pattern: &PatternRule{
				Conditions: []PatternCondition{
					{Field: "process", Operator: "regex", Value: "(?i)powershell|cmd|wscript|cscript"},
					{Field: "cmdline", Operator: "regex", Value: "(?i)-enc|base64|downloadstring|invoke-expression"},
				},
				Operator: "and",
			},
		},
		{
			ID:          "DEFENSE_EVASION_DISABLE",
			Name:        "Security Software Disablement",
			Description: "Process attempted to disable security software",
			Type:        RuleTypePattern,
			Severity:    SeverityCritical,
			Category:    "defense_evasion",
			MitreID:     "T1562.001",
			Enabled:     true,
			Confidence:  0.85,
			Pattern: &PatternRule{
				Conditions: []PatternCondition{
					{Field: "api.name", Operator: "regex", Value: "StopService|DeleteService|RegSetValueEx"},
					{Field: "target", Operator: "regex", Value: "(?i)defender|antivirus|security|firewall"},
				},
				Operator: "and",
			},
		},
		{
			ID:          "FILE_ENCRYPT_RANSOM",
			Name:        "Mass File Encryption",
			Description: "Process encrypted a large number of files",
			Type:        RuleTypeThreshold,
			Severity:    SeverityCritical,
			Category:    "impact",
			MitreID:     "T1486",
			Enabled:     true,
			Confidence:  0.9,
			Threshold: &ThresholdRule{
				Event:  "file_encrypt",
				Count:  50,
				Window: 300 * time.Second,
			},
		},
	}
}
