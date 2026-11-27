// SPDX-License-Identifier: GPL-3.0-only
// This file is part of EagleSandbox.
package fuzz

import (
	"strings"
	"testing"

	"github.com/eaglesandbox/eaglesandbox/internal/proto"
)

func TestPlanTiers(t *testing.T) {
	tests := []struct {
		name   string
		uptime int64
		want   TimePolicy
	}{
		{"zero uptime", 0, TimePolicy{DilateSleeps: true, SleepFactor: 4.0, JitterMs: 250, CoarseClock: false}},
		{"ten minutes", 600, TimePolicy{DilateSleeps: true, SleepFactor: 4.0, JitterMs: 250, CoarseClock: false}},
		{"half hour", 1800, TimePolicy{DilateSleeps: true, SleepFactor: 2.5, JitterMs: 120, CoarseClock: false}},
		{"one hour", 3600, TimePolicy{DilateSleeps: true, SleepFactor: 2.5, JitterMs: 120, CoarseClock: false}},
		{"one day", 86400, TimePolicy{DilateSleeps: true, SleepFactor: 1.5, JitterMs: 60, CoarseClock: false}},
		{"three days", 259200, TimePolicy{DilateSleeps: false, SleepFactor: 1.0, JitterMs: 30, CoarseClock: false}},
		{"one month", 2592000, TimePolicy{DilateSleeps: false, SleepFactor: 1.0, JitterMs: 30, CoarseClock: true}},
		{"negative clamps to fresh tier", -5, TimePolicy{DilateSleeps: true, SleepFactor: 4.0, JitterMs: 250, CoarseClock: false}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Plan(tt.uptime); got != tt.want {
				t.Errorf("Plan(%d) = %+v, want %+v", tt.uptime, got, tt.want)
			}
		})
	}
}

func TestPlanMonotonic(t *testing.T) {
	// Longer uptimes must never be treated more aggressively.
	ups := []int64{0, 120, 600, 1200, 3600, 43200, 86400, 200000, 604800, 900000}
	prev := Plan(ups[0])
	for _, u := range ups[1:] {
		cur := Plan(u)
		if cur.SleepFactor > prev.SleepFactor {
			t.Errorf("sleep factor increased at uptime %d: %v > %v", u, cur.SleepFactor, prev.SleepFactor)
		}
		if cur.JitterMs > prev.JitterMs {
			t.Errorf("jitter increased at uptime %d", u)
		}
		prev = cur
	}
}

func validProfile() proto.EnvProfile {
	return proto.EnvProfile{
		GeneratedAt:        1_730_000_000_000_000,
		Hostname:           "DESKTOP-A1B2C3D",
		MacAddress:         "AC-BC-32-11-22-33",
		BiosVendor:         "American Megatrends Inc.",
		BoardVendor:        "ASUSTeK COMPUTER INC.",
		BoardProduct:       "PRIME-B450M-A",
		DiskModel:          "Samsung SSD 860 EVO 1TB",
		GpuName:            "NVIDIA GeForce GTX 1660",
		SystemManufacturer: "Dell Inc.",
		CpuName:            "Intel(R) Core(TM) i7-9700 CPU @ 3.00GHz",
		ProcessorCount:     1,
		LogicalProcessors:  8,
		RamMB:              16384,
		ScreenWidth:        1920,
		ScreenHeight:       1080,
		MousePresent:       true,
		KeyboardPresent:    true,
		LastBootMicros:     1_730_000_000_000_000 - 7200*1_000_000,
		UptimeSeconds:      7200,
	}
}

func TestVerifyConsistencyValid(t *testing.T) {
	p := validProfile()
	if problems := VerifyConsistency(&p); len(problems) != 0 {
		t.Errorf("valid profile flagged: %v", problems)
	}
}

func TestVerifyConsistencyProblems(t *testing.T) {
	tests := []struct {
		name     string
		mutate   func(*proto.EnvProfile)
		wantFrag string
	}{
		{
			name:     "uptime disagrees with last boot",
			mutate:   func(p *proto.EnvProfile) { p.UptimeSeconds = 86400 },
			wantFrag: "disagrees",
		},
		{
			name:     "last boot in the future",
			mutate:   func(p *proto.EnvProfile) { p.LastBootMicros = p.GeneratedAt + 5_000_000; p.UptimeSeconds = 7200 },
			wantFrag: "future",
		},
		{
			name:     "fresh boot tell",
			mutate:   func(p *proto.EnvProfile) { p.UptimeSeconds = 30; p.LastBootMicros = p.GeneratedAt - 30*1_000_000 },
			wantFrag: "fresh-boot",
		},
		{
			name:     "malformed mac",
			mutate:   func(p *proto.EnvProfile) { p.MacAddress = "ACBC32112233" },
			wantFrag: "malformed MAC",
		},
		{
			name:     "virtualization oui",
			mutate:   func(p *proto.EnvProfile) { p.MacAddress = "00-50-56-11-22-33" },
			wantFrag: "virtualization vendor OUI",
		},
		{
			name:     "locally administered bit",
			mutate:   func(p *proto.EnvProfile) { p.MacAddress = "FA-BC-DE-11-22-33" },
			wantFrag: "locally-administered",
		},
		{
			name:     "single logical core",
			mutate:   func(p *proto.EnvProfile) { p.LogicalProcessors = 1 },
			wantFrag: "low-core sandbox tell",
		},
		{
			name: "cpu core count exceeds logical processors",
			mutate: func(p *proto.EnvProfile) {
				p.CpuName = "AMD Ryzen 9 5900X 12-Core Processor"
				p.LogicalProcessors = 4
			},
			wantFrag: "12 cores",
		},
		{
			name:     "low ram",
			mutate:   func(p *proto.EnvProfile) { p.RamMB = 1024 },
			wantFrag: "low-memory",
		},
		{
			name:     "low resolution",
			mutate:   func(p *proto.EnvProfile) { p.ScreenWidth = 800; p.ScreenHeight = 600 },
			wantFrag: "low-resolution",
		},
		{
			name:     "no mouse",
			mutate:   func(p *proto.EnvProfile) { p.MousePresent = false },
			wantFrag: "mouse/keyboard",
		},
		{
			name:     "virtualized bios string",
			mutate:   func(p *proto.EnvProfile) { p.BiosVendor = "innotek GmbH" },
			wantFrag: "bios_vendor",
		},
		{
			name:     "analysis hostname",
			mutate:   func(p *proto.EnvProfile) { p.Hostname = "WIN-ANALYSIS01" },
			wantFrag: "analysis host",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := validProfile()
			tt.mutate(&p)
			problems := VerifyConsistency(&p)
			if len(problems) == 0 {
				t.Fatalf("expected a problem containing %q, got none", tt.wantFrag)
			}
			var found bool
			for _, pr := range problems {
				if strings.Contains(pr, tt.wantFrag) {
					found = true
				}
			}
			if !found {
				t.Errorf("problems %v do not contain fragment %q", problems, tt.wantFrag)
			}
		})
	}
}

func TestVerifyConsistencyNil(t *testing.T) {
	if problems := VerifyConsistency(nil); len(problems) != 1 || problems[0] != "nil environment profile" {
		t.Errorf("nil profile problems = %v", problems)
	}
}
