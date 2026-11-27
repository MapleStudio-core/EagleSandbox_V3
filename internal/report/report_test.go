// SPDX-License-Identifier: GPL-3.0-only
// This file is part of EagleSandbox.
package report

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/eaglesandbox/eaglesandbox/internal/evasion"
	"github.com/eaglesandbox/eaglesandbox/internal/ioa"
	"github.com/eaglesandbox/eaglesandbox/internal/ioc"
	"github.com/eaglesandbox/eaglesandbox/internal/proto"
	"github.com/eaglesandbox/eaglesandbox/internal/scoring"
)

func sampleData() Data {
	score := scoring.Verdict(
		[]ioa.Finding{{RuleID: "EAGLE-0002", RuleName: "Classic remote-thread process injection",
			Severity: "critical", Technique: "T1055.001", Evidence: "CreateRemoteThread target=svchost", FirstSeen: 1000}},
		[]evasion.Finding{{RuleID: "EAGLE-EV-001", RuleName: "VMware backdoor probe",
			Severity: "high", Category: evasion.CatVMCheck, Evidence: `IN PORT 0x5658`}},
		[]string{"high"},
		3,
	)
	return Data{
		TaskID:     "task-42",
		AnalyzedAt: 1730000000_000000,
		Sample:     proto.TaskSubmission{SampleName: "evil.exe", SampleSHA256: "ab12cd"},
		Summary: Summary{
			TotalEvents: 7, ByCategory: map[string]int{"process": 2, "memory": 1},
			UniqueProcs: 2, IOACount: 1, MaxSeverity: "critical",
			Techniques: []TechniqueStat{{ID: "T1055.001", Name: "Process Injection: CreateRemoteThread", Count: 1}},
		},
		Score: score,
		IOA: []ioa.Finding{{RuleID: "EAGLE-0002", RuleName: "Classic remote-thread process injection",
			Severity: "critical", Technique: "T1055.001", Evidence: "CreateRemoteThread target=svchost", FirstSeen: 1000}},
		Evasion: []evasion.Finding{{RuleID: "EAGLE-EV-001", RuleName: "VMware backdoor probe", Severity: "high", Category: evasion.CatVMCheck, Evidence: "IN PORT 0x5658", RecommendedControl: "hide backdoor port"}},
		Stealth: evasion.StealthPosture{Score: 85, ChecksDefeated: []string{"MAC OUI virtualization vendor"}, ChecksExposed: []string{"near-zero uptime"}},
		IOC:     ioc.IOCSet{URLs: []string{"https://evil-c2.example/payload"}, Domains: []string{"evil-c2.example"}, IPv4: []string{"203.0.113.7"}, Hashes: []ioc.HashInfo{{SHA256: "deadbeef", Name: "dropped.bin", Kind: "dropped_file"}}},
		Timeline: []TimelineEntry{
			{Seq: 1, TS: 1000, Pname: "evil.exe", API: "CreateRemoteThread", Target: "svchost.exe"},
			{Seq: 2, TS: 2000, Pname: "evil.exe", API: "InternetOpenUrlW", Target: "https://evil-c2.example/payload"},
		},
		Techniques: []TechniqueStat{{ID: "T1055.001", Name: "Process Injection: CreateRemoteThread", Count: 1}},
	}
}

func TestRenderHTMLKeyFragments(t *testing.T) {
	d := sampleData()
	d.IOA = []ioa.Finding{{RuleID: "EAGLE-0002", RuleName: "Classic remote-thread process injection",
		Severity: "critical", Technique: "T1055.001", Evidence: "CreateRemoteThread target=svchost", FirstSeen: 1000}}
	html, err := RenderHTML(d)
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	s := string(html)
	for _, frag := range []string{
		"EagleSandbox", "task-42", "evil.exe", "ab12cd",
		"GPL-3.0", "v-critical", "critical",
		"T1055.001", "ATT&amp;CK technique coverage",
		"Behaviour timeline", "CreateRemoteThread",
		"EAGLE-EV-001", "VMware backdoor probe",
		"evil-c2.example", "203.0.113.7", "deadbeef",
		"stealth score", "Family clues",
	} {
		if !strings.Contains(s, frag) {
			t.Errorf("html missing fragment %q", frag)
		}
	}
}

func TestRenderHTMLSelfContained(t *testing.T) {
	d := sampleData()
	d.IOA = []ioa.Finding{}
	html, err := RenderHTML(d)
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	s := string(html)
	for _, forbidden := range []string{"<script", "<link", "src=\"http", "href=\"http", "@import", "url(http"} {
		if strings.Contains(strings.ToLower(s), strings.ToLower(forbidden)) {
			t.Errorf("html references external/JS resource via %q", forbidden)
		}
	}
}

func TestRenderHTMLNeutralisesHostileFields(t *testing.T) {
	d := sampleData()
	d.IOA = []ioa.Finding{}
	d.Timeline = []TimelineEntry{{Seq: 1, TS: 1, Pname: "x", API: "y", Target: `<script>alert("sqli")</script>`}}
	html, err := RenderHTML(d)
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	s := string(html)
	if strings.Contains(s, "<script>") {
		t.Error("hostile target was not sanitised")
	}
	if !strings.Contains(s, "&lt;script&gt;") {
		t.Error("sanitised target missing")
	}
}

func TestRenderHTMLTimelineTruncation(t *testing.T) {
	d := sampleData()
	d.IOA = []ioa.Finding{}
	for i := 0; i < maxTimelineRows+100; i++ {
		d.Timeline = append(d.Timeline, TimelineEntry{Seq: int64(i), TS: int64(i), Pname: "p", API: "a"})
	}
	html, err := RenderHTML(d)
	if err != nil {
		t.Fatalf("RenderHTML: %v", err)
	}
	if !strings.Contains(string(html), "Timeline truncated") {
		t.Error("expected truncation notice")
	}
	if strings.Contains(string(html), fmt.Sprintf("<td>%d</td>", maxTimelineRows+99)) {
		t.Error("timeline rows not truncated")
	}
}

func TestRenderJSONShape(t *testing.T) {
	d := sampleData()
	data, err := RenderJSON(d)
	if err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	var generic map[string]any
	if err := json.Unmarshal(data, &generic); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, key := range []string{"task_id", "analyzed_at", "sample", "summary", "score",
		"ioa_findings", "evasion_findings", "stealth_posture", "iocs", "timeline", "techniques"} {
		if _, ok := generic[key]; !ok {
			t.Errorf("json missing top-level key %q", key)
		}
	}
	var back Data
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("round trip: %v", err)
	}
	if back.TaskID != d.TaskID || back.Score.Score != d.Score.Score || len(back.Timeline) != len(d.Timeline) {
		t.Errorf("round trip mismatch: %+v", back)
	}
}

func TestRenderEmptyData(t *testing.T) {
	html, err := RenderHTML(Data{})
	if err != nil {
		t.Fatalf("RenderHTML(empty): %v", err)
	}
	if !strings.Contains(string(html), "No techniques observed") {
		t.Error("empty report should degrade gracefully")
	}
}
