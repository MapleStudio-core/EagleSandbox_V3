package antitamper

import (
	"strings"
	"testing"

	"github.com/eaglesandbox/eaglesandbox/internal/proto"
)

const agent = "eagle_agent.dll"

func tev(seq int64, api, target, detail string) proto.BehaviorEvent {
	return proto.BehaviorEvent{
		Seq: seq, API: api, Category: proto.CatProcess, PID: 1000,
		ProcessName: "sample.exe", Action: "call", Target: target, Detail: detail,
	}
}

func ids(fs []Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.ID
	}
	return out
}

func containsID(fs []Finding, id string) bool {
	for _, f := range fs {
		if f.ID == id {
			return true
		}
	}
	return false
}

func TestDetectVectors(t *testing.T) {
	cases := []struct {
		name  string
		event proto.BehaviorEvent
		want  string // expected finding ID ("" = expect no finding)
	}{
		{"terminate", tev(1, "TerminateProcess", "pid 3000 (eagle_agent.dll)", ""),
			"EAGLE-AT-001"},
		{"open-terminate", tev(2, "OpenProcess", "eagle_agent", "access=PROCESS_TERMINATE"),
			"EAGLE-AT-002"},
		{"write-memory", tev(3, "WriteProcessMemory", "pid 3000 eagle_agent.dll+0x1234",
			"patched hook prologue"), "EAGLE-AT-003"},
		{"protect", tev(4, "VirtualProtectEx", "eagle_agent.dll .text", "PAGE_READWRITE"),
			"EAGLE-AT-004"},
		{"freelibrary", tev(5, "FreeLibrary", "eagle_agent.dll", ""), "EAGLE-AT-005"},
		{"ldrunregister", tev(6, "LdrUnregisterDll", "eagle_agent.dll", ""), "EAGLE-AT-006"},
		{"stop-service", tev(7, "ControlService", "eagle_agent service",
			"SERVICE_CONTROL_STOP"), "EAGLE-AT-007"},
		{"clock", tev(8, "NtSetSystemTime", "", "rollback 3600s"), "EAGLE-AT-009"},
		{"debug", tev(9, "DebugActiveProcess", "3000 eagle_agent.dll", ""), "EAGLE-AT-010"},
		// negatives
		{"terminate-other", tev(10, "TerminateProcess", "pid 4000 (notepad.exe)", ""), ""},
		{"open-no-terminate", tev(11, "OpenProcess", "eagle_agent", "access=PROCESS_QUERY"), ""},
		{"write-other", tev(12, "WriteProcessMemory", "pid 4000 shell32.dll+0x10", ""), ""},
		{"benign-exec", tev(13, "CreateProcessW", "cmd.exe /c dir", ""), ""},
	}
	for _, tc := range cases {
		got := Detect([]proto.BehaviorEvent{tc.event}, agent)
		if tc.want == "" {
			if len(got) != 0 {
				t.Errorf("%s: expected no findings, got %v", tc.name, ids(got))
			}
			continue
		}
		if !containsID(got, tc.want) {
			t.Errorf("%s: expected %s, got %v", tc.name, tc.want, ids(got))
		}
		for _, f := range got {
			if f.Countermeasure == "" || f.Severity == "" || f.Technique == "" {
				t.Errorf("%s: finding %s must carry technique/severity/countermeasure",
					tc.name, f.ID)
			}
			if len(f.Evidence) == 0 || len(f.EventSeqs) == 0 {
				t.Errorf("%s: finding %s must carry evidence and seqs", tc.name, f.ID)
			}
		}
	}
}

func TestDetectSeqGap(t *testing.T) {
	events := []proto.BehaviorEvent{
		tev(1, "CreateFileW", "a.txt", ""),
		tev(2, "CreateFileW", "b.txt", ""),
		tev(7, "CreateFileW", "c.txt", ""), // 3..6 missing
		tev(8, "CreateFileW", "d.txt", ""),
		tev(30, "CreateFileW", "e.txt", ""), // another gap
	}
	got := Detect(events, agent)
	if !containsID(got, "EAGLE-AT-008") {
		t.Fatalf("expected seq-gap finding, got %v", ids(got))
	}
	for _, f := range got {
		if f.ID == "EAGLE-AT-008" {
			if len(f.EventSeqs) != 2 || f.EventSeqs[0] != 7 || f.EventSeqs[1] != 30 {
				t.Errorf("gap seqs = %v, want [7 30]", f.EventSeqs)
			}
			if len(f.Evidence) == 0 || !strings.Contains(f.Evidence[0], "missing") {
				t.Errorf("gap evidence = %v", f.Evidence)
			}
		}
	}
}

func TestDetectNoSeqGapWhenContiguous(t *testing.T) {
	events := []proto.BehaviorEvent{
		tev(1, "CreateFileW", "a.txt", ""),
		tev(2, "CreateFileW", "b.txt", ""),
		tev(3, "CreateFileW", "c.txt", ""),
	}
	if got := Detect(events, agent); containsID(got, "EAGLE-AT-008") {
		t.Errorf("contiguous stream must not report gaps: %v", ids(got))
	}
}

func TestDetectEmptyAndNil(t *testing.T) {
	if got := Detect(nil, agent); got != nil {
		t.Errorf("empty input must yield no findings, got %v", got)
	}
}

func TestDetectAgentModuleDefault(t *testing.T) {
	// An empty module name must still protect the default agent identity.
	got := Detect([]proto.BehaviorEvent{
		tev(1, "TerminateProcess", "pid 3000 (eagle_agent)", ""),
	}, "")
	if !containsID(got, "EAGLE-AT-001") {
		t.Errorf("expected default agent base to match, got %v", ids(got))
	}
}

func TestDetectSortedByID(t *testing.T) {
	events := []proto.BehaviorEvent{
		tev(1, "NtSetSystemTime", "", ""),
		tev(2, "TerminateProcess", "eagle_agent.dll", ""),
		tev(9, "FreeLibrary", "eagle_agent.dll", ""), // gap 3..8
	}
	got := Detect(events, agent)
	for i := 1; i < len(got); i++ {
		if got[i-1].ID >= got[i].ID {
			t.Fatalf("findings not sorted by ID: %v", ids(got))
		}
	}
	if len(got) != 4 {
		t.Errorf("expected 4 findings (clock, terminate, freelibrary, gap), got %v", ids(got))
	}
}
