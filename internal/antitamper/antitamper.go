// Package antitamper detects sample behavior that targets the monitoring
// agent itself rather than the system: killing it, unhooking it, unloading
// it, stopping its service, forging or silencing its event stream, or
// tampering with the clock it timestamps events with.
//
// COMPLIANCE NOTE: every detection below was authored independently for
// EagleSandbox. The vectors are modelled on publicly documented
// defense-impairment techniques (MITRE ATT&CK T1562 family) expressed against
// this project's own agent; no rule text or data structure was copied from any
// third-party sandbox or EDR product.
package antitamper

import (
	"fmt"
	"sort"
	"strings"

	"github.com/eaglesandbox/eaglesandbox/internal/proto"
)

// Finding is one detected tampering attempt against the agent.
type Finding struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Severity       string   `json:"severity"`
	Technique      string   `json:"technique"`
	Countermeasure string   `json:"countermeasure"`
	Evidence       []string `json:"evidence"`
	EventSeqs      []int64  `json:"event_seqs"`
	PID            uint32   `json:"pid,omitempty"`
	ProcessName    string   `json:"pname,omitempty"`
}

// tamperRule is one catalog entry. An event matches when its API is in apis
// (case-insensitive exact match) and, when requireAgent is set, the agent
// module base name appears in the event's target/detail.
type tamperRule struct {
	id             string
	name           string
	severity       string
	technique      string
	countermeasure string
	apis           []string
	needles        []string // extra lower-cased substrings required in detail
	requireAgent   bool
}

var tamperCatalog = []tamperRule{
	{
		id: "EAGLE-AT-001", name: "terminate-agent-process", severity: "high",
		technique:      "T1562.001 impair defenses (kill monitoring process)",
		countermeasure: "Grant the agent process a restrictive SDDL that denies PROCESS_TERMINATE to non-system SIDs; the control plane marks the task compromised when the stream stops.",
		apis:           []string{"terminateprocess"},
		requireAgent:   true,
	},
	{
		id: "EAGLE-AT-002", name: "open-agent-with-terminate-right", severity: "medium",
		technique:      "T1562.001 impair defenses (acquire kill handle)",
		countermeasure: "Deny PROCESS_TERMINATE via the agent's process SDDL before OpenProcess can obtain the handle.",
		apis:           []string{"openprocess"},
		needles:        []string{"terminate"},
		requireAgent:   true,
	},
	{
		id: "EAGLE-AT-003", name: "writeprocessmemory-agent", severity: "high",
		technique:      "T1562.001 impair defenses (patch agent / remove hooks)",
		countermeasure: "The guest-side eagle_guard CRC32 self-check re-validates hooked prologues and refuses uploads once patched bytes are detected.",
		apis:           []string{"writeprocessmemory", "ntwritevirtualmemory"},
		requireAgent:   true,
	},
	{
		id: "EAGLE-AT-004", name: "virtualprotect-agent", severity: "medium",
		technique:      "T1562.001 impair defenses (unhook precursor: re-protect agent pages)",
		countermeasure: "Keep hook pages read-execute; the guard thread restores and re-validates protections periodically.",
		apis:           []string{"virtualprotectex", "ntprotectvirtualmemory"},
		requireAgent:   true,
	},
	{
		id: "EAGLE-AT-005", name: "freelibrary-agent", severity: "high",
		technique:      "T1562.001 impair defenses (unload agent module)",
		countermeasure: "Pin the agent DLL (extra LoadLibrary reference + LdrAddRefDll) so FreeLibrary cannot drop it to zero.",
		apis:           []string{"freelibrary", "freelibraryex"},
		requireAgent:   true,
	},
	{
		id: "EAGLE-AT-006", name: "ldrunregisterdll-agent", severity: "high",
		technique:      "T1562.001 impair defenses (unlink agent from loader lists)",
		countermeasure: "Pin the agent with LdrAddRefDll; LdrUnregisterDll on a pinned module is refused by the loader.",
		apis:           []string{"ldrunregisterdll"},
		requireAgent:   true,
	},
	{
		id: "EAGLE-AT-007", name: "stop-agent-service", severity: "high",
		technique:      "T1562.001 impair defenses (stop monitoring service)",
		countermeasure: "Run the agent service with a DACL that denies SERVICE_STOP/DELETE to sample SIDs; containment.Integrity() penalizes the missing stream.",
		apis:           []string{"controlservice", "stopservice", "deleteservice", "changeserviceconfig"},
		requireAgent:   true,
	},
	{
		id: "EAGLE-AT-009", name: "system-clock-tamper", severity: "medium",
		technique:      "T1562.001 / T1070 timestamp forgery (set system time)",
		countermeasure: "Deny SeSystemtimePrivilege in the guest; timestamp events with the control-plane clock so NtSetSystemTime cannot rewrite the timeline.",
		apis:           []string{"ntsetsystemtime", "setsystemtime"},
	},
	{
		id: "EAGLE-AT-010", name: "debug-agent", severity: "medium",
		technique:      "T1622 debugger / instrumentation check against the agent",
		countermeasure: "Deny debug-object access to the agent via its process SDDL; the guard records attach attempts as events.",
		apis: []string{"isdebuggerpresent", "checkremotedebuggerpresent",
			"debugactiveprocess", "ntqueryinformationprocess", "readprocessmemory"},
		requireAgent: true,
	},
}

// seqGapRule describes the stream-integrity finding (not API based).
const (
	seqGapID        = "EAGLE-AT-008"
	seqGapName      = "event-stream-sequence-gap"
	seqGapSeverity  = "high"
	seqGapTechnique = "T1562.001 impair defenses (silence / forge monitoring stream)"
	seqGapControl   = "The guest-side guard watchdog refuses uploads after a gap; the control plane lowers the containment posture (containment.Integrity) and re-runs the sample on a fresh VM."
)

// Detect scans the event stream for tampering aimed at the monitoring agent.
// agentModule is the agent image name (e.g. "eagle_agent.dll"); matching is
// done against its base name without extension so both the module and the
// service name are covered. Returns findings ordered by ID.
func Detect(events []proto.BehaviorEvent, agentModule string) []Finding {
	base := strings.ToLower(agentModule)
	base = strings.TrimSuffix(base, ".dll")
	if base == "" {
		base = "eagle_agent"
	}

	matches := make([][]proto.BehaviorEvent, len(tamperCatalog))
	for _, ev := range events {
		api := strings.ToLower(ev.API)
		// The tamper *target* is the agent; the caller name is deliberately
		// excluded so the agent's own events never self-match.
		hay := strings.ToLower(ev.Target + " " + ev.Detail)
		for r := range tamperCatalog {
			rule := &tamperCatalog[r]
			if !apiIn(api, rule.apis) {
				continue
			}
			if rule.requireAgent && !strings.Contains(hay, base) {
				continue
			}
			if len(rule.needles) > 0 && !anyNeedle(strings.ToLower(ev.Detail), rule.needles) {
				continue
			}
			matches[r] = append(matches[r], ev)
		}
	}

	var out []Finding
	for r := range tamperCatalog {
		evs := matches[r]
		if len(evs) == 0 {
			continue
		}
		rule := &tamperCatalog[r]
		out = append(out, buildFinding(rule, evs))
	}

	if gaps, seqs, evid := seqGaps(events); gaps > 0 {
		out = append(out, Finding{
			ID:             seqGapID,
			Name:           seqGapName,
			Severity:       seqGapSeverity,
			Technique:      seqGapTechnique,
			Countermeasure: seqGapControl,
			Evidence:       evid,
			EventSeqs:      seqs,
		})
	}

	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func apiIn(api string, apis []string) bool {
	for _, a := range apis {
		if api == a {
			return true
		}
	}
	return false
}

func anyNeedle(hay string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(hay, n) {
			return true
		}
	}
	return false
}

func buildFinding(rule *tamperRule, evs []proto.BehaviorEvent) Finding {
	f := Finding{
		ID:             rule.id,
		Name:           rule.name,
		Severity:       rule.severity,
		Technique:      rule.technique,
		Countermeasure: rule.countermeasure,
	}
	limit := len(evs)
	if limit > 8 {
		limit = 8
	}
	for _, ev := range evs[:limit] {
		f.Evidence = append(f.Evidence, fmt.Sprintf(
			"seq %d: %s pid %d (%s) target=%q", ev.Seq, ev.API, ev.PID, ev.ProcessName, ev.Target))
		f.EventSeqs = append(f.EventSeqs, ev.Seq)
	}
	f.PID = evs[0].PID
	f.ProcessName = evs[0].ProcessName
	return f
}

// seqGaps counts forward jumps in the monotonic per-session sequence numbers
// and returns the first few gap descriptions.
func seqGaps(events []proto.BehaviorEvent) (int, []int64, []string) {
	gaps := 0
	var seqs []int64
	var evid []string
	var prev int64
	seen := false
	for _, ev := range events {
		if ev.Seq <= 0 {
			continue
		}
		if seen && ev.Seq > prev+1 {
			gaps++
			seqs = append(seqs, ev.Seq)
			if len(evid) < 8 {
				evid = append(evid, fmt.Sprintf(
					"seq %d follows seq %d: %d event(s) missing", ev.Seq, prev, ev.Seq-prev-1))
			}
		}
		prev = ev.Seq
		seen = true
	}
	return gaps, seqs, evid
}
