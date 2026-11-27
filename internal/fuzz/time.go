// Package fuzz implements control-plane fuzzing policies that make the
// analysis environment's *time* behaviour hostile to timing-based sandbox
// detection (MITRE ATT&CK T1497.003 "Time Based Evasion" family).
//
// Samples commonly sleep for a fixed interval and compare wall-clock / tick
// deltas against CPU cycles or message-pump activity to decide whether the
// machine is "real". The policy produced here tells the agent how to dilate
// sleeps, jitter clocks and coarsen tick granularity so those checks resolve
// in favour of the sandbox, and the profile-consistency verifier catches
// environment profiles whose own timing facts contradict each other.
//
// COMPLIANCE NOTE: the policy tiers and verification checks below are original
// EagleSandbox design decisions informed only by publicly documented evasion
// techniques. No code, thresholds or wording were copied from any third-party
// sandbox or fuzzer project.
//
// SPDX-License-Identifier: GPL-3.0-only
// This file is part of EagleSandbox.
package fuzz

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/eaglesandbox/eaglesandbox/internal/envprofile"
	"github.com/eaglesandbox/eaglesandbox/internal/proto"
)

// TimePolicy is the derived time-fuzzing instruction set for one task.
type TimePolicy struct {
	DilateSleeps bool    `json:"dilate_sleeps"` // stretch sample Sleep() calls
	SleepFactor  float64 `json:"sleep_factor"`  // multiplier applied to sleep durations
	JitterMs     int     `json:"jitter_ms"`     // +/- random offset injected per timer tick
	CoarseClock  bool    `json:"coarse_clock"`  // quantise GetTickCount-style reads
}

// Plan derives a deterministic time-fuzzing policy from the uptime (seconds)
// the environment profile advertises. A freshly-booted machine is the most
// suspicious context for a timing check, so short uptimes get the most
// aggressive dilation; long-lived "used workstation" profiles need only mild
// jitter, and very old uptimes switch to a coarse clock so tick deltas look
// quantised like a real desktop's low-resolution timer.
func Plan(uptimeSeconds int64) TimePolicy {
	switch {
	case uptimeSeconds <= 600: // <= 10 min: fresh-boot tell
		return TimePolicy{DilateSleeps: true, SleepFactor: 4.0, JitterMs: 250, CoarseClock: false}
	case uptimeSeconds <= 3600: // <= 1 h
		return TimePolicy{DilateSleeps: true, SleepFactor: 2.5, JitterMs: 120, CoarseClock: false}
	case uptimeSeconds <= 86400: // <= 1 day
		return TimePolicy{DilateSleeps: true, SleepFactor: 1.5, JitterMs: 60, CoarseClock: false}
	case uptimeSeconds <= 604800: // <= 7 days
		return TimePolicy{DilateSleeps: false, SleepFactor: 1.0, JitterMs: 30, CoarseClock: false}
	default: // > 7 days: plausible long-running desktop
		return TimePolicy{DilateSleeps: false, SleepFactor: 1.0, JitterMs: 30, CoarseClock: true}
	}
}

// reCoreCount extracts "N-Core" style core counts from CPU model names.
var reCoreCount = regexp.MustCompile(`(?i)(\d+)-core`)

var reMAC = regexp.MustCompile(`^[0-9A-Fa-f]{2}(?:[-:][0-9A-Fa-f]{2}){5}$`)

// VerifyConsistency self-checks an environment profile for internal timing and
// identity contradictions that would themselves betray the sandbox (an
// inconsistent spoof is worse than none). It returns one human-readable
// problem per finding; an empty slice means the profile is self-consistent.
func VerifyConsistency(p *proto.EnvProfile) []string {
	if p == nil {
		return []string{"nil environment profile"}
	}
	var problems []string

	// --- uptime vs last-boot consistency ---
	if p.LastBootMicros > 0 && p.GeneratedAt > 0 {
		derived := (p.GeneratedAt - p.LastBootMicros) / 1_000_000
		if derived < 0 {
			problems = append(problems, "last boot is in the future relative to profile generation")
		} else if diff := derived - p.UptimeSeconds; diff > 60 || diff < -60 {
			problems = append(problems, fmt.Sprintf(
				"uptime_seconds (%d) disagrees with generated_at - last_boot_micros (%d)", p.UptimeSeconds, derived))
		}
	}
	if p.UptimeSeconds < 3600 {
		problems = append(problems, fmt.Sprintf("uptime %ds is a fresh-boot tell (< 1h)", p.UptimeSeconds))
	}

	// --- MAC address legality ---
	if p.MacAddress == "" {
		problems = append(problems, "empty MAC address")
	} else {
		if !reMAC.MatchString(p.MacAddress) {
			problems = append(problems, fmt.Sprintf("malformed MAC address %q", p.MacAddress))
		} else {
			if envprofile.IsVirtualizationOUI(p.MacAddress) {
				problems = append(problems, fmt.Sprintf("MAC %q uses a virtualization vendor OUI", p.MacAddress))
			}
			first, err := macFirstOctet(p.MacAddress)
			if err == nil && first&0x02 != 0 {
				problems = append(problems, fmt.Sprintf("MAC %q has the locally-administered bit set", p.MacAddress))
			}
		}
	}

	// --- logical cores vs CPU name ---
	if p.LogicalProcessors < 2 {
		problems = append(problems, fmt.Sprintf("logical processor count %d is a low-core sandbox tell", p.LogicalProcessors))
	}
	if m := reCoreCount.FindStringSubmatch(p.CpuName); m != nil {
		var cores int
		fmt.Sscanf(m[1], "%d", &cores)
		if cores > 0 && p.LogicalProcessors < cores {
			problems = append(problems, fmt.Sprintf(
				"CPU %q advertises %d cores but only %d logical processors", p.CpuName, cores, p.LogicalProcessors))
		}
	}
	if p.ProcessorCount < 1 || p.LogicalProcessors < p.ProcessorCount {
		problems = append(problems, fmt.Sprintf(
			"processor topology inconsistent: %d packages / %d logical cores", p.ProcessorCount, p.LogicalProcessors))
	}

	// --- peripheral / display / memory sandbox tells ---
	if p.RamMB < 2048 {
		problems = append(problems, fmt.Sprintf("RAM %dMB is a low-memory sandbox tell", p.RamMB))
	}
	if p.ScreenWidth*p.ScreenHeight > 0 && (p.ScreenWidth < 1024 || p.ScreenHeight < 768) {
		problems = append(problems, fmt.Sprintf("screen %dx%d is a low-resolution sandbox tell", p.ScreenWidth, p.ScreenHeight))
	}
	if !p.MousePresent || !p.KeyboardPresent {
		problems = append(problems, "missing mouse/keyboard input devices")
	}

	// --- virtualization identifier leaks ---
	for _, pair := range []struct{ field, value string }{
		{"hostname", p.Hostname}, {"bios_vendor", p.BiosVendor}, {"board_vendor", p.BoardVendor},
		{"board_product", p.BoardProduct}, {"disk_model", p.DiskModel}, {"gpu_name", p.GpuName},
		{"cpu_name", p.CpuName}, {"system_manufacturer", p.SystemManufacturer},
	} {
		if envprofile.LooksVirtualized(pair.value) {
			problems = append(problems, fmt.Sprintf("%s %q betrays virtualization", pair.field, pair.value))
		}
	}
	if h := strings.ToUpper(p.Hostname); strings.Contains(h, "ANALYSIS") || strings.Contains(h, "SANDBOX") ||
		strings.HasPrefix(h, "WIN-") {
		problems = append(problems, fmt.Sprintf("hostname %q looks like an analysis host", p.Hostname))
	}

	return problems
}

// macFirstOctet parses the first byte of a MAC address written with either
// "-" or ":" separators.
func macFirstOctet(mac string) (byte, error) {
	sep := "-"
	if !strings.Contains(mac, "-") {
		sep = ":"
	}
	parts := strings.SplitN(mac, sep, 2)
	var v int
	if _, err := fmt.Sscanf(parts[0], "%02x", &v); err != nil {
		return 0, err
	}
	return byte(v), nil
}
