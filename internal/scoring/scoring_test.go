// SPDX-License-Identifier: GPL-3.0-only
// This file is part of EagleSandbox.
package scoring

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/eaglesandbox/eaglesandbox/internal/evasion"
	"github.com/eaglesandbox/eaglesandbox/internal/ioa"
)

func ioaF(id, sev, tech, name string) ioa.Finding {
	return ioa.Finding{RuleID: id, RuleName: name, Severity: sev, Technique: tech}
}

func evF(id, sev string, cat evasion.Category) evasion.Finding {
	return evasion.Finding{RuleID: id, Severity: sev, Category: cat}
}

func TestVerdictBands(t *testing.T) {
	tests := []struct {
		name     string
		ioa      []ioa.Finding
		ev       []evasion.Finding
		tamper   []string
		iocCount int
		wantBand string
		wantMin  int
		wantMax  int
	}{
		{
			name:     "empty stream is clean",
			wantBand: VerdictClean,
			wantMin:  0,
			wantMax:  4,
		},
		{
			name:     "single low ioa",
			ioa:      []ioa.Finding{ioaF("EAGLE-0017", "low", "T1112", "Registry value modification")},
			wantBand: VerdictClean,
			wantMin:  0,
			wantMax:  4,
		},
		{
			name:     "single medium ioa is low",
			ioa:      []ioa.Finding{ioaF("EAGLE-0010", "medium", "T1071", "Possible C2 beaconing")},
			wantBand: VerdictLow,
			wantMin:  5,
			wantMax:  24,
		},
		{
			name:     "single critical ioa is medium",
			ioa:      []ioa.Finding{ioaF("EAGLE-0002", "critical", "T1055.001", "Classic remote-thread process injection")},
			wantBand: VerdictMedium,
			wantMin:  25,
			wantMax:  49,
		},
		{
			name: "multiple critical ioa stack into high",
			ioa: []ioa.Finding{
				ioaF("EAGLE-0002", "critical", "T1055.001", "Classic remote-thread process injection"),
				ioaF("EAGLE-0006", "critical", "T1490", "Volume shadow copy deletion"),
				ioaF("EAGLE-0008", "critical", "T1003.001", "LSASS process access"),
				ioaF("EAGLE-0012", "critical", "T1055.012", "Process hollowing"),
				ioaF("EAGLE-0001", "high", "T1059.003", "Encoded PowerShell command line"),
			},
			wantBand: VerdictHigh,
			wantMin:  50,
			wantMax:  74,
		},
		{
			name:     "saturating evidence reaches critical",
			ioa:      manyFindings("critical", 12),
			tamper:   []string{"critical", "critical", "high"},
			iocCount: 8,
			wantBand: VerdictCritical,
			wantMin:  75,
			wantMax:  100,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Verdict(tt.ioa, tt.ev, tt.tamper, tt.iocCount)
			if got.Verdict != tt.wantBand {
				t.Errorf("Verdict band = %q (score %d), want %q", got.Verdict, got.Score, tt.wantBand)
			}
			if got.Score < tt.wantMin || got.Score > tt.wantMax {
				t.Errorf("Score = %d, want in [%d,%d]", got.Score, tt.wantMin, tt.wantMax)
			}
			if got.Score < 0 || got.Score > 100 {
				t.Errorf("Score %d outside 0-100", got.Score)
			}
		})
	}
}

func manyFindings(sev string, n int) []ioa.Finding {
	out := make([]ioa.Finding, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, ioaF("EAGLE-ATK-9999", sev, "T1055.001", "injection chain"))
	}
	return out
}

func TestSeverityWeightsAndDecay(t *testing.T) {
	tests := []struct {
		name      string
		ioa       []ioa.Finding
		wantScore int
	}{
		{
			name:      "critical weight 25",
			ioa:       []ioa.Finding{ioaF("A", "critical", "", "")},
			wantScore: 25,
		},
		{
			name:      "high weight 12",
			ioa:       []ioa.Finding{ioaF("A", "high", "", "")},
			wantScore: 12,
		},
		{
			name:      "medium weight 5",
			ioa:       []ioa.Finding{ioaF("A", "medium", "", "")},
			wantScore: 5,
		},
		{
			name:      "low weight 1",
			ioa:       []ioa.Finding{ioaF("A", "low", "", "")},
			wantScore: 1,
		},
		{
			name: "three full-weight then decay",
			ioa: []ioa.Finding{
				ioaF("A", "critical", "", ""), ioaF("B", "critical", "", ""), ioaF("C", "critical", "", ""),
				ioaF("D", "critical", "", ""), ioaF("E", "critical", "", ""), ioaF("F", "critical", "", ""),
			},
			// 3*25 + 3*12.5 = 112.5 -> capped at ioaCap 70
			wantScore: 70,
		},
		{
			name:      "unknown severity treated as low",
			ioa:       []ioa.Finding{ioaF("A", "catastrophic", "", "")},
			wantScore: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Verdict(tt.ioa, nil, nil, 0)
			if got.IOAScore != tt.wantScore {
				t.Errorf("IOAScore = %d, want %d (total %d)", got.IOAScore, tt.wantScore, got.Score)
			}
		})
	}
}

func TestEvasionAndTamperAxes(t *testing.T) {
	tests := []struct {
		name       string
		ev         []evasion.Finding
		tamper     []string
		wantEv     int
		wantTamper int
	}{
		{
			name:   "one high probe plus category diversity bonus",
			ev:     []evasion.Finding{evF("EAGLE-EV-001", "high", evasion.CatVMCheck)},
			wantEv: 9, // 6 + 1 category * 3
		},
		{
			name: "probes across many categories capped at 20",
			ev: []evasion.Finding{
				evF("E1", "critical", evasion.CatVMCheck),
				evF("E2", "critical", evasion.CatDebuggerCheck),
				evF("E3", "critical", evasion.CatTimingEvasion),
				evF("E4", "critical", evasion.CatUserActivity),
				evF("E5", "critical", evasion.CatAnalysisTool),
			},
			wantEv: 20,
		},
		{
			name:       "tamper critical weight 20",
			tamper:     []string{"critical"},
			wantTamper: 20,
		},
		{
			name:       "tamper decay caps at 30",
			tamper:     []string{"critical", "critical", "critical", "critical", "critical", "critical"},
			wantTamper: 30,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Verdict(nil, tt.ev, tt.tamper, 0)
			if tt.wantEv != 0 && got.EvasionScore != tt.wantEv {
				t.Errorf("EvasionScore = %d, want %d", got.EvasionScore, tt.wantEv)
			}
			if tt.wantTamper != 0 && got.TamperScore != tt.wantTamper {
				t.Errorf("TamperScore = %d, want %d", got.TamperScore, tt.wantTamper)
			}
		})
	}
}

func TestFamilyClues(t *testing.T) {
	tests := []struct {
		name       string
		ioa        []ioa.Finding
		iocCount   int
		wantFamily string
		wantAbsent string
	}{
		{
			name:       "ransomware from impact techniques",
			ioa:        []ioa.Finding{ioaF("EAGLE-0006", "critical", "T1490", "Volume shadow copy deletion")},
			wantFamily: "ransomware",
			wantAbsent: "injector",
		},
		{
			name:       "infostealer from credential dumping",
			ioa:        []ioa.Finding{ioaF("EAGLE-0008", "critical", "T1003.001", "LSASS process access")},
			wantFamily: "infostealer",
			wantAbsent: "ransomware",
		},
		{
			name:       "injector from T1055 family",
			ioa:        []ioa.Finding{ioaF("EAGLE-0002", "critical", "T1055.001", "Classic remote-thread process injection")},
			wantFamily: "injector",
			wantAbsent: "downloader",
		},
		{
			name:       "downloader from ingress transfer plus IOCs",
			ioa:        []ioa.Finding{ioaF("EAGLE-0016", "medium", "T1105", "Remote file download (URLDownloadToFile)")},
			iocCount:   3,
			wantFamily: "downloader",
			wantAbsent: "infostealer",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Verdict(tt.ioa, nil, nil, tt.iocCount)
			var have, absent bool
			for _, fc := range got.FamilyClues {
				if fc.Family == tt.wantFamily && fc.Confidence > 0 && len(fc.Signals) > 0 {
					have = true
				}
				if fc.Family == tt.wantAbsent {
					absent = true
				}
			}
			if !have {
				t.Errorf("family %q clue missing; got %+v", tt.wantFamily, got.FamilyClues)
			}
			if absent {
				t.Errorf("unexpected family %q in %+v", tt.wantAbsent, got.FamilyClues)
			}
			// clues must be ordered by descending confidence
			for i := 1; i < len(got.FamilyClues); i++ {
				if got.FamilyClues[i-1].Confidence < got.FamilyClues[i].Confidence {
					t.Errorf("family clues not sorted by confidence: %+v", got.FamilyClues)
				}
			}
		})
	}
}

func TestConfidenceAndMetadata(t *testing.T) {
	clean := Verdict(nil, nil, nil, 0)
	if clean.Verdict != VerdictClean || clean.Confidence != 80 {
		t.Errorf("clean run: got verdict %q conf %d, want clean/80", clean.Verdict, clean.Confidence)
	}
	if clean.MaxSeverity != "none" {
		t.Errorf("clean MaxSeverity = %q, want none", clean.MaxSeverity)
	}

	busy := Verdict(
		[]ioa.Finding{ioaF("A", "critical", "T1055", "x"), ioaF("B", "high", "T1059.001", "y")},
		[]evasion.Finding{evF("E1", "medium", evasion.CatVMCheck)},
		[]string{"high"},
		4,
	)
	if busy.DistinctRules != 3 {
		t.Errorf("DistinctRules = %d, want 3", busy.DistinctRules)
	}
	if busy.MaxSeverity != "critical" {
		t.Errorf("MaxSeverity = %q, want critical", busy.MaxSeverity)
	}
	if busy.IOCCount != 4 || busy.IOCBonus != 4 {
		t.Errorf("IOC fields: count %d bonus %d, want 4/4", busy.IOCCount, busy.IOCBonus)
	}
	if busy.Confidence < 35 || busy.Confidence > 95 {
		t.Errorf("Confidence %d out of range", busy.Confidence)
	}
}

func TestResultJSONRoundTrip(t *testing.T) {
	r := Verdict([]ioa.Finding{ioaF("A", "critical", "T1055", "injection")}, nil, []string{"high"}, 2)
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, key := range []string{`"score"`, `"verdict"`, `"confidence"`, `"family_clues"`, `"ioc_count"`, `"max_severity"`} {
		if !strings.Contains(string(data), key) {
			t.Errorf("json missing tag %s: %s", key, data)
		}
	}
	var back Result
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if back.Score != r.Score || back.Verdict != r.Verdict || len(back.FamilyClues) != len(r.FamilyClues) {
		t.Errorf("round trip mismatch: %+v vs %+v", back, r)
	}
}
