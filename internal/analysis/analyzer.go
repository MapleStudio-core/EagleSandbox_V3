// Package analysis turns a raw agent report into a structured, human-readable
// analysis result by running the IOA engine and the IOC extractor. This module
// is original EagleSandbox code.
package analysis

import (
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/eaglesandbox/eaglesandbox/internal/antitamper"
	"github.com/eaglesandbox/eaglesandbox/internal/attackdb"
	"github.com/eaglesandbox/eaglesandbox/internal/containment"
	"github.com/eaglesandbox/eaglesandbox/internal/evasion"
	"github.com/eaglesandbox/eaglesandbox/internal/ioa"
	"github.com/eaglesandbox/eaglesandbox/internal/ioa/rules"
	"github.com/eaglesandbox/eaglesandbox/internal/ioc"
	"github.com/eaglesandbox/eaglesandbox/internal/proto"
	"github.com/eaglesandbox/eaglesandbox/internal/scoring"
	"github.com/eaglesandbox/eaglesandbox/internal/timeline"
)

// Shared, immutable detection engines. Both engines keep per-scan state in
// local structures, so a single instance can serve concurrent tasks. Building
// them once removes the per-task cost of rule indexing and regex
// pre-compilation across the full rule corpus.
var (
	ioaOnce     sync.Once
	ioaEngine   *ioa.Engine
	evasionOnce sync.Once
	evasionEng  *evasion.Engine
)

func sharedIOAEngine() *ioa.Engine {
	ioaOnce.Do(func() {
		ioaEngine = ioa.NewEngine(append(rules.BuiltinRules(), attackdb.AttackRules()...))
	})
	return ioaEngine
}

func sharedEvasionEngine() *evasion.Engine {
	evasionOnce.Do(func() { evasionEng = evasion.NewEngine(evasion.BuiltinRules()) })
	return evasionEng
}

// Summary aggregates high-level statistics for a run.
type Summary struct {
	TotalEvents int             `json:"total_events"`
	ByCategory  map[string]int  `json:"by_category"`
	UniqueProcs int             `json:"unique_processes"`
	IOACount    int             `json:"ioa_count"`
	MaxSeverity string          `json:"max_severity"`
	Techniques  []TechniqueStat `json:"techniques"`
}

// TechniqueStat is one MITRE ATT&CK technique observed in the run, ranked by
// how often it appeared. Technique names are public ATT&CK facts.
type TechniqueStat struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// TimelineEntry is one condensed behavior record for the report timeline.
type TimelineEntry struct {
	Seq    int64  `json:"seq"`
	TS     int64  `json:"ts"`
	Pname  string `json:"pname"`
	API    string `json:"api"`
	Target string `json:"target"`
}

// Report is the final analysis document.
type Report struct {
	TaskID     string                 `json:"task_id"`
	AnalyzedAt int64                  `json:"analyzed_at"`
	Sample     proto.TaskSubmission   `json:"sample"`
	Summary    Summary                `json:"summary"`
	IOA        []ioa.Finding          `json:"ioa_findings"`
	Evasion    []evasion.Finding      `json:"evasion_findings"`
	Stealth    evasion.StealthPosture `json:"stealth_posture"`
	IOC        ioc.IOCSet             `json:"iocs"`
	Timeline   []TimelineEntry        `json:"timeline"`

	// Anti-anti-sandbox correlation: weighted cumulative index over the
	// evasion findings plus a cross-category probe-burst analysis.
	EvasionScore evasion.Correlation `json:"evasion_correlation"`
	// Escape-precursor behaviour observed in the sample's own event stream
	// (container/VM boundary probing, hypervisor devices, metadata endpoints).
	Escape []containment.EscapeFinding `json:"escape_findings"`
	// Attempts by the sample to silence or tamper with the monitoring agent.
	Tamper []antitamper.Finding `json:"tamper_findings"`
	// Containment health: event-stream integrity + agent liveness posture.
	Containment containment.Posture `json:"containment_posture"`
	// Process tree reconstructed from the event stream (PPID lineage).
	ProcessTree []*timeline.Node `json:"process_tree,omitempty"`
	// Final calibrated verdict combining all detection axes.
	Score scoring.Result `json:"score"`
}

var severityRank = map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}

// Analyze runs the full detection pipeline over a raw report. The env profile
// (when supplied) is used to assess how stealthy the prepared analysis
// environment is against the catalog of known sandbox-evasion checks.
func Analyze(taskID string, sample proto.TaskSubmission, rep *proto.AgentReport, profile *proto.EnvProfile) Report {
	findings := sharedIOAEngine().Scan(rep.Events)
	iocs := ioc.Extract(rep.Events, rep.Artifacts)

	evFindings := sharedEvasionEngine().Scan(rep.Events)
	if evFindings == nil {
		evFindings = []evasion.Finding{}
	}
	// Cross-category probe bursts: many distinct environment checks inside a
	// short window is itself a strong anti-sandbox signal, even when each
	// individual probe looks benign.
	evFindings = append(evFindings, evasion.DetectBursts(rep.Events, 3, 60_000)...)
	evCorrelation := evasion.Score(evFindings)
	posture := evasion.Assess(profile)

	// Escape-precursor and agent-tamper detection over the same stream.
	escapeFindings := containment.DetectEscapeVectors(rep.Events)
	if escapeFindings == nil {
		escapeFindings = []containment.EscapeFinding{}
	}
	tamperFindings := antitamper.Detect(rep.Events, "eagle_agent")
	if tamperFindings == nil {
		tamperFindings = []antitamper.Finding{}
	}
	tamperSeverities := make([]string, 0, len(tamperFindings))
	for _, f := range tamperFindings {
		tamperSeverities = append(tamperSeverities, f.Severity)
	}

	// Event-stream integrity: count sequence gaps in the agent's own stream. A
	// gap means the agent was silenced or its buffer was selectively dropped.
	seqGaps := 0
	{
		seqs := make([]int64, 0, len(rep.Events))
		for _, e := range rep.Events {
			seqs = append(seqs, e.Seq)
		}
		sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
		for i := 1; i < len(seqs); i++ {
			if seqs[i]-seqs[i-1] > 1 {
				seqGaps++
			}
		}
	}
	contPosture := containment.Integrity(seqGaps, len(rep.Events) == 0)

	// Calibrated final verdict across all detection axes.
	iocCount := len(iocs.Domains) + len(iocs.IPv4) + len(iocs.URLs) +
		len(iocs.Mutexes) + len(iocs.Registry) + len(iocs.FilePaths) + len(iocs.Hashes)
	score := scoring.Verdict(findings, evFindings, tamperSeverities, iocCount)

	byCat := map[string]int{}
	procs := map[uint32]struct{}{}
	techCounts := map[string]int{}
	for _, e := range rep.Events {
		byCat[string(e.Category)]++
		procs[e.PID] = struct{}{}
		tid := e.Technique
		if tid == "" {
			// Fallback inference so coverage is still reported when an event
			// arrives without an agent-supplied tag. This mirrors the agent's
			// clean-room ATT&CK mapping (public technique identifiers only).
			tid = inferTechnique(e)
		}
		if tid != "" {
			techCounts[tid]++
		}
	}

	// Rank ATT&CK techniques by frequency (ties broken by id for stability).
	techs := make([]TechniqueStat, 0, len(techCounts))
	for id, c := range techCounts {
		techs = append(techs, TechniqueStat{ID: id, Name: attackName(id), Count: c})
	}
	sort.SliceStable(techs, func(i, j int) bool {
		if techs[i].Count != techs[j].Count {
			return techs[i].Count > techs[j].Count
		}
		return techs[i].ID < techs[j].ID
	})

	maxSev := "none"
	for _, f := range findings {
		if severityRank[f.Severity] > severityRank[maxSev] {
			maxSev = f.Severity
		}
	}

	tl := make([]TimelineEntry, 0, len(rep.Events))
	for _, e := range rep.Events {
		tl = append(tl, TimelineEntry{
			Seq:    e.Seq,
			TS:     e.Timestamp,
			Pname:  e.ProcessName,
			API:    e.API,
			Target: e.Target,
		})
	}
	sort.SliceStable(tl, func(i, j int) bool {
		if tl[i].TS != tl[j].TS {
			return tl[i].TS < tl[j].TS
		}
		return tl[i].Seq < tl[j].Seq
	})

	return Report{
		TaskID:     taskID,
		AnalyzedAt: time.Now().UnixMicro(),
		Sample:     sample,
		Summary: Summary{
			TotalEvents: len(rep.Events),
			ByCategory:  byCat,
			UniqueProcs: len(procs),
			IOACount:    len(findings),
			MaxSeverity: maxSev,
			Techniques:  techs,
		},
		IOA:          findings,
		Evasion:      evFindings,
		Stealth:      posture,
		IOC:          iocs,
		Timeline:     tl,
		EvasionScore: evCorrelation,
		Escape:       escapeFindings,
		Tamper:       tamperFindings,
		Containment:  contPosture,
		ProcessTree:  timeline.BuildTree(rep.Events),
		Score:        score,
	}
}

// attackNames maps ATT&CK technique identifiers to their public names so the
// report can show human-readable coverage. These are factual references to the
// public MITRE ATT&CK framework, not derived from any other project.
var attackNames = map[string]string{
	"T1055":     "Process Injection",
	"T1055.002": "Process Injection: CreateRemoteThread",
	"T1055.004": "Process Injection: APC",
	"T1134":     "Access Token Manipulation",
	"T1218":     "System Binary Proxy Execution",
	"T1218.005": "System Binary Proxy Execution: Mshta",
	"T1218.010": "System Binary Proxy Execution: Regsvr32",
	"T1218.011": "System Binary Proxy Execution: Rundll32",
	"T1059":     "Command and Scripting Interpreter",
	"T1059.001": "Command and Scripting Interpreter: PowerShell",
	"T1059.003": "Command and Scripting Interpreter: Windows Command Shell",
	"T1059.005": "Command and Scripting Interpreter: Visual Basic",
	"T1622":     "Debugger Evasion",
	"T1497.001": "Virtualization/Sandbox Evasion: System Checks",
	"T1497.003": "Virtualization/Sandbox Evasion: Time Based",
	"T1003":     "OS Credential Dumping",
	"T1003.001": "OS Credential Dumping: LSASS Memory",
	"T1105":     "Ingress Tool Transfer",
	"T1071.001": "Application Layer Protocol: Web Protocols",
	"T1490":     "Inhibit System Recovery",
	"T1543.003": "Create or Modify System Process: Windows Service",
	"T1547.001": "Boot or Logon Autostart: Registry Run Keys",
	"T1053.002": "Scheduled Task/Job: At",
	"T1053.005": "Scheduled Task/Job: Scheduled Task",
	"T1486":     "Data Encrypted for Impact",
}

func attackName(id string) string {
	if n, ok := attackNames[id]; ok {
		return n
	}
	if n, ok := attackdb.TechniqueNames[id]; ok {
		return n
	}
	return id
}

// inferTechnique is the control-plane mirror of the agent's clean-room ATT&CK
// mapping (see agent/src/eagle_attack.cpp). It lets the report show technique
// coverage even for events that arrive without an agent-supplied tag. Technique
// identifiers are public MITRE ATT&CK facts; the association logic is original.
func inferTechnique(e proto.BehaviorEvent) string {
	api := strings.ToLower(e.API)
	cat := strings.ToLower(string(e.Category))
	target := strings.ToLower(e.Target)
	detail := strings.ToLower(e.Detail)
	hay := target + " " + detail

	switch {
	// Process injection / code loading
	case api == "createremotethread" || api == "ntcreatethreadex":
		return "T1055.002"
	case api == "queueuserapc":
		return "T1055.004"
	case api == "virtualallocex" || api == "writeprocessmemory" ||
		api == "ntwritevirtualmemory":
		return "T1055"
	case api == "createprocesswithtokenw":
		return "T1134"
	// Proxy-execution LOLBins
	case api == "rundll32":
		return "T1218.011"
	case api == "regsvr32":
		return "T1218.010"
	case api == "mshta":
		return "T1218.005"
	// Command & scripting interpreters
	case api == "powershell":
		return "T1059.001"
	case api == "cmd":
		return "T1059.003"
	case api == "wscript" || api == "cscript":
		return "T1059.005"
	// Discovery / evasion helpers
	case api == "isdebuggerpresent" || api == "checkremotedebuggerpresent" ||
		api == "outputdebugstringw" || api == "ntqueryinformationprocess":
		return "T1622"
	case api == "rdtsc" || api == "queryperformancecounter" || api == "gettickcount":
		return "T1497.003"
	case api == "getadaptersinfo" || api == "getadaptersaddresses":
		return "T1497.001"
	// Credential / ingress / C2
	case api == "openprocess":
		return "T1003"
	case api == "urldownloadtofilew":
		return "T1105"
	case api == "winhttpsendrequest" || api == "internetopenurlw":
		return "T1071.001"
	case api == "vssadmin":
		return "T1490"
	case api == "createservicew":
		return "T1543.003"
	}

	// Registry Run-key persistence
	if cat == "registry" && strings.EqualFold(e.Action, "setvalue") &&
		strings.Contains(target, "currentversion\\run") {
		return "T1547.001"
	}
	// WMI system-information discovery
	if cat == "wmi" && (strings.Contains(hay, "win32_bios") ||
		strings.Contains(hay, "win32_baseboard") ||
		strings.Contains(hay, "win32_diskdrive") ||
		strings.Contains(hay, "csproduct") ||
		strings.Contains(hay, "serialnumber")) {
		return "T1082"
	}
	// Child interpreters / tools appearing in command lines or details
	for _, kv := range []struct{ needle, id string }{
		{"powershell.exe", "T1059.001"},
		{"cmd.exe", "T1059.003"},
		{"wscript.exe", "T1059.005"},
		{"cscript.exe", "T1059.005"},
		{"rundll32", "T1218.011"},
		{"regsvr32", "T1218.010"},
		{"mshta", "T1218.005"},
		{"vssadmin", "T1490"},
		{"shadow", "T1490"},
		{"lsass", "T1003.001"},
		{"schtasks", "T1053.005"},
		{"at.exe", "T1053.002"},
	} {
		if strings.Contains(hay, kv.needle) {
			return kv.id
		}
	}
	return ""
}
