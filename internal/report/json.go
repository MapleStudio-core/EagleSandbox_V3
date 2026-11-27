// Package report renders a completed EagleSandbox analysis into portable
// documents: a fully self-contained HTML report (inline CSS, no JavaScript,
// no external resources) and a machine-readable JSON export.
//
// The package defines its own input structure, Data, whose JSON shape mirrors
// analysis.Report so the integrator can convert one to the other without any
// import cycle. All layout and styling are original EagleSandbox work; the
// report deliberately does not imitate the visual identity or markup layout of
// any third-party sandbox product.
//
// SPDX-License-Identifier: GPL-3.0-only
// This file is part of EagleSandbox.
package report

import (
	"encoding/json"

	"github.com/eaglesandbox/eaglesandbox/internal/antitamper"
	"github.com/eaglesandbox/eaglesandbox/internal/containment"
	"github.com/eaglesandbox/eaglesandbox/internal/evasion"
	"github.com/eaglesandbox/eaglesandbox/internal/ioa"
	"github.com/eaglesandbox/eaglesandbox/internal/ioc"
	"github.com/eaglesandbox/eaglesandbox/internal/proto"
	"github.com/eaglesandbox/eaglesandbox/internal/scoring"
)

// TechniqueStat is one observed MITRE ATT&CK technique with its event count.
type TechniqueStat struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Summary aggregates high-level run statistics (JSON-compatible with
// analysis.Summary).
type Summary struct {
	TotalEvents int             `json:"total_events"`
	ByCategory  map[string]int  `json:"by_category"`
	UniqueProcs int             `json:"unique_processes"`
	IOACount    int             `json:"ioa_count"`
	MaxSeverity string          `json:"max_severity"`
	Techniques  []TechniqueStat `json:"techniques"`
}

// TimelineEntry is one condensed behaviour record for the report timeline.
type TimelineEntry struct {
	Seq    int64  `json:"seq"`
	TS     int64  `json:"ts"`
	Pname  string `json:"pname"`
	API    string `json:"api"`
	Target string `json:"target"`
}

// Data is the complete input for one rendered report. Field names and JSON
// tags align with analysis.Report; the extra Score field carries the fused
// verdict produced by the scoring package.
type Data struct {
	TaskID     string                      `json:"task_id"`
	AnalyzedAt int64                       `json:"analyzed_at"`
	Sample     proto.TaskSubmission        `json:"sample"`
	Summary    Summary                     `json:"summary"`
	Score      scoring.Result              `json:"score"`
	IOA        []ioa.Finding               `json:"ioa_findings"`
	Evasion    []evasion.Finding           `json:"evasion_findings"`
	Stealth    evasion.StealthPosture      `json:"stealth_posture"`
	IOC        ioc.IOCSet                  `json:"iocs"`
	Timeline   []TimelineEntry             `json:"timeline"`
	Techniques []TechniqueStat             `json:"techniques"`
	Escape     []containment.EscapeFinding `json:"escape_findings"`
	Tamper     []antitamper.Finding        `json:"tamper_findings"`
}

// RenderJSON serialises a report Data into indented JSON.
func RenderJSON(d Data) ([]byte, error) {
	return json.MarshalIndent(d, "", "  ")
}
