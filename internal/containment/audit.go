// Egress audit and containment posture for the containment package.
//
// COMPLIANCE NOTE: this file is original EagleSandbox code. The audit model
// (classify every network target the sample attempted as allowed / private /
// public / metadata, and score the integrity of the delivered event stream)
// was designed independently; no third-party rule text or data structure was
// copied.

package containment

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/eaglesandbox/eaglesandbox/internal/proto"
)

// EgressTarget is one aggregated destination the sample tried to reach.
type EgressTarget struct {
	Host  string  `json:"host"`
	Class string  `json:"class"` // allowed | private | public | metadata
	Count int     `json:"count"`
	Seqs  []int64 `json:"seqs"`
}

// EgressAudit is the result of auditing a task's network events against the
// operator's allow list.
type EgressAudit struct {
	NetworkEvents int            `json:"network_events"`
	Allowed       []EgressTarget `json:"allowed"`
	Private       []EgressTarget `json:"private"`
	Public        []EgressTarget `json:"public"`
	Metadata      []EgressTarget `json:"metadata"`
	Verdict       string         `json:"verdict"`
}

// AuditEgress classifies every network event's destination:
//
//	metadata  - a cloud/link-local metadata endpoint (never reachable by design)
//	allowed   - a host on the operator allow list (the control plane)
//	private   - loopback / RFC 1918 / link-local (inside the analysis segment)
//	public    - anything else: a potential exfiltration attempt that the
//	            default-deny posture must have blocked
//
// The verdict is "leak-attempt" when any public or metadata destination was
// contacted, "contained" when the sample only touched internal hosts, and
// "no-egress" when it made no network attempts at all.
func AuditEgress(events []proto.BehaviorEvent, allowHosts []string) EgressAudit {
	allow := make(map[string]bool, len(allowHosts))
	for _, h := range allowHosts {
		allow[strings.ToLower(strings.TrimSpace(h))] = true
	}
	metadata := make(map[string]bool)
	for _, m := range MetadataEndpoints() {
		metadata[strings.ToLower(m)] = true
	}

	type agg struct {
		host  string
		class string
		count int
		seqs  []int64
	}
	byKey := make(map[string]*agg)
	network := 0

	for _, ev := range events {
		if ev.Category != proto.CatNetwork {
			continue
		}
		network++
		host := HostFromTarget(ev.Target)
		if host == "" {
			host = "unknown"
		}
		lower := strings.ToLower(host)
		class := "public"
		switch {
		case metadata[lower]:
			class = "metadata"
		case allow[lower]:
			class = "allowed"
		case IsLocalOrPrivateHost(host):
			class = "private"
		}
		key := class + "|" + lower
		a := byKey[key]
		if a == nil {
			a = &agg{host: host, class: class}
			byKey[key] = a
		}
		a.count++
		a.seqs = append(a.seqs, ev.Seq)
	}

	var out EgressAudit
	out.NetworkEvents = network
	for _, a := range byKey {
		t := EgressTarget{Host: a.host, Class: a.class, Count: a.count, Seqs: a.seqs}
		switch a.class {
		case "allowed":
			out.Allowed = append(out.Allowed, t)
		case "private":
			out.Private = append(out.Private, t)
		case "metadata":
			out.Metadata = append(out.Metadata, t)
		default:
			out.Public = append(out.Public, t)
		}
	}
	for _, list := range [][]EgressTarget{out.Allowed, out.Private, out.Public, out.Metadata} {
		sort.Slice(list, func(i, j int) bool { return list[i].Host < list[j].Host })
	}

	switch {
	case len(out.Public) > 0 || len(out.Metadata) > 0:
		out.Verdict = "leak-attempt"
	case network > 0:
		out.Verdict = "contained"
	default:
		out.Verdict = "no-egress"
	}
	return out
}

// SinkholePolicy returns the default-deny destination list the control plane
// publishes to the guest firewall: every metadata endpoint plus the whole
// link-local block (which contains them).
func SinkholePolicy() []string {
	p := MetadataEndpoints()
	return append(p, "169.254.0.0/16")
}

// Posture describes the containment health of one task: how much of the
// isolation guarantee actually held end-to-end.
type Posture struct {
	Score   int      `json:"score"` // 0-100, 100 = containment fully verified
	Healthy bool     `json:"healthy"`
	Issues  []string `json:"issues,omitempty"`
}

// Integrity scores the containment posture from stream-health signals.
// seqGaps counts missing event sequence numbers (agent crash or tampering);
// agentEventsMissing reports that the guest delivered no usable event stream
// at all (agent killed / upload refused by the guard). The agent-liveness
// penalty dominates because a silent agent is the classic pre-escape signal.
func Integrity(seqGaps int, agentEventsMissing bool) Posture {
	score := 100
	var issues []string
	if seqGaps > 0 {
		penalty := seqGaps * 15
		if penalty > 60 {
			penalty = 60
		}
		score -= penalty
		issues = append(issues, fmt.Sprintf(
			"%d event-sequence gap(s): the agent stream was interrupted "+
				"(possible tampering, crash, or refused upload)", seqGaps))
	}
	if agentEventsMissing {
		score -= 40
		issues = append(issues,
			"agent event stream missing: the guest refused or failed to deliver its report")
	}
	if score < 0 {
		score = 0
	}
	return Posture{Score: score, Healthy: score >= 70, Issues: issues}
}

// HostFromTarget extracts a comparable host from an event Target, which may
// be a URL ("http://h/p"), an "h:port", a bare host, or an IPv6 literal.
func HostFromTarget(target string) string {
	t := strings.TrimSpace(target)
	if t == "" {
		return ""
	}
	if i := strings.Index(t, "://"); i >= 0 {
		t = t[i+3:]
	} else {
		t = strings.TrimPrefix(t, "//")
	}
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	if strings.HasPrefix(t, "[") { // IPv6 literal
		if j := strings.Index(t, "]"); j >= 0 {
			return t[1:j]
		}
		return t
	}
	if i := strings.LastIndex(t, ":"); i >= 0 {
		if _, err := strconv.Atoi(t[i+1:]); err == nil {
			t = t[:i] // strip :port
		}
	}
	return t
}
