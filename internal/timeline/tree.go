// Package timeline reconstructs the process map of one analysis run
// from the flat BehaviourEvent stream reported by the guest agent.
//
// It provides two views:
//   - BuildTree:       the parent/child process tree (PPID chain), with
//     unobserved parents ("orphans") mounted at the root so no evidence is
//     lost when the parent process exited before instrumentation started;
//   - ProcessSummary:  per-process condensed statistics with key-behaviour
//     markers (first injection, first persistence, first network egress).
//
// COMPLIANCE NOTE: this is original EagleSandbox code. The data structures and
// heuristics were designed independently; no layout, naming or logic was
// copied from any third-party sandbox or process-tree library.
//
// SPDX-License-Identifier: GPL-3.0-only
// This file is part of EagleSandbox.
package timeline

import (
	"sort"
	"strings"

	"github.com/eaglesandbox/eaglesandbox/internal/proto"
)

// Node is one process in the reconstructed tree.
type Node struct {
	PID        uint32  `json:"pid"`
	PPID       uint32  `json:"ppid"`
	Name       string  `json:"name"`
	FirstExec  int64   `json:"first_exec"`  // unix micros of the process' first observed event
	LastSeen   int64   `json:"last_seen"`   // unix micros of the process' last observed event
	EventCount int     `json:"event_count"` // events attributed to this pid
	Children   []*Node `json:"children"`
	Orphan     bool    `json:"orphan"` // true when the parent was never observed
}

// Summary condenses everything one process did during the run.
type Summary struct {
	PID            uint32         `json:"pid"`
	PPID           uint32         `json:"ppid"`
	Name           string         `json:"name"`
	FirstTs        int64          `json:"first_ts"`
	LastTs         int64          `json:"last_ts"`
	EventCount     int            `json:"event_count"`
	Categories     map[string]int `json:"categories"`
	FirstInjection int64          `json:"first_injection,omitempty"`
	FirstPersist   int64          `json:"first_persistence,omitempty"`
	FirstNetwork   int64          `json:"first_network,omitempty"`
	HasInjection   bool           `json:"has_injection"`
	HasPersistence bool           `json:"has_persistence"`
	HasNetwork     bool           `json:"has_network"`
}

// BuildTree groups events by PID, links nodes through the PPID chain and
// returns the forest roots sorted by first execution time. Processes whose
// parent id never appears in the stream are mounted at the root and flagged
// as orphans.
func BuildTree(events []proto.BehaviorEvent) []*Node {
	nodes := map[uint32]*Node{}
	var order []uint32

	for _, ev := range events {
		n, ok := nodes[ev.PID]
		if !ok {
			n = &Node{PID: ev.PID, Name: ev.ProcessName, FirstExec: ev.Timestamp, LastSeen: ev.Timestamp}
			nodes[ev.PID] = n
			order = append(order, ev.PID)
		}
		if ev.Timestamp < n.FirstExec {
			n.FirstExec = ev.Timestamp
		}
		if ev.Timestamp > n.LastSeen {
			n.LastSeen = ev.Timestamp
		}
		n.EventCount++
		// Adopt the first non-zero parent seen for this pid; later events may
		// legitimately report pid==ppid==0 placeholders, so only fill once.
		if n.PPID == 0 && ev.PPID != 0 && ev.PPID != ev.PID {
			n.PPID = ev.PPID
		}
		if n.Name == "" && ev.ProcessName != "" {
			n.Name = ev.ProcessName
		}
	}

	// Link children to parents; anything without an observed parent becomes a
	// root (orphan mounting).
	var roots []*Node
	pids := append([]uint32(nil), order...)
	sort.Slice(pids, func(i, j int) bool {
		if nodes[pids[i]].FirstExec != nodes[pids[j]].FirstExec {
			return nodes[pids[i]].FirstExec < nodes[pids[j]].FirstExec
		}
		return pids[i] < pids[j]
	})
	for _, pid := range pids {
		n := nodes[pid]
		parent, ok := nodes[n.PPID]
		if !ok || n.PPID == 0 {
			if n.PPID != 0 {
				n.Orphan = true
			}
			roots = append(roots, n)
			continue
		}
		parent.Children = append(parent.Children, n)
	}
	for _, n := range nodes {
		sort.SliceStable(n.Children, func(i, j int) bool {
			if n.Children[i].FirstExec != n.Children[j].FirstExec {
				return n.Children[i].FirstExec < n.Children[j].FirstExec
			}
			return n.Children[i].PID < n.Children[j].PID
		})
	}
	return roots
}

// ProcessSummary returns per-process condensed statistics keyed by PID.
func ProcessSummary(events []proto.BehaviorEvent) map[uint32]Summary {
	sums := map[uint32]*Summary{}
	for _, ev := range events {
		s, ok := sums[ev.PID]
		if !ok {
			s = &Summary{
				PID:        ev.PID,
				Name:       ev.ProcessName,
				Categories: map[string]int{},
				FirstTs:    ev.Timestamp,
				LastTs:     ev.Timestamp,
			}
			sums[ev.PID] = s
		}
		if ev.Timestamp < s.FirstTs {
			s.FirstTs = ev.Timestamp
		}
		if ev.Timestamp > s.LastTs {
			s.LastTs = ev.Timestamp
		}
		if s.PPID == 0 && ev.PPID != 0 && ev.PPID != ev.PID {
			s.PPID = ev.PPID
		}
		if s.Name == "" && ev.ProcessName != "" {
			s.Name = ev.ProcessName
		}
		s.EventCount++
		s.Categories[string(ev.Category)]++

		switch {
		case isInjection(ev):
			if !s.HasInjection || ev.Timestamp < s.FirstInjection {
				s.FirstInjection = ev.Timestamp
			}
			s.HasInjection = true
		case isPersistence(ev):
			if !s.HasPersistence || ev.Timestamp < s.FirstPersist {
				s.FirstPersist = ev.Timestamp
			}
			s.HasPersistence = true
		case ev.Category == proto.CatNetwork:
			if !s.HasNetwork || ev.Timestamp < s.FirstNetwork {
				s.FirstNetwork = ev.Timestamp
			}
			s.HasNetwork = true
		}
	}
	out := make(map[uint32]Summary, len(sums))
	for pid, s := range sums {
		out[pid] = *s
	}
	return out
}

// ---------------------------------------------------------------------------
// key-behaviour classification (original heuristics over public ATT&CK ids)
// ---------------------------------------------------------------------------

var injectionAPIs = map[string]bool{
	"createremotethread":   true,
	"ntcreatethreadex":     true,
	"writeprocessmemory":   true,
	"ntwritevirtualmemory": true,
	"virtualallocex":       true,
	"queueuserapc":         true,
	"setthreadcontext":     true,
}

// isInjection reports whether an event looks like code injected into another
// process: a known injection primitive, a T1055 technique tag, or a
// memory/thread event aimed at a foreign pid.
func isInjection(ev proto.BehaviorEvent) bool {
	if strings.HasPrefix(strings.ToUpper(ev.Technique), "T1055") {
		return true
	}
	if injectionAPIs[strings.ToLower(ev.API)] {
		return true
	}
	if (ev.Category == proto.CatMemory || ev.Category == proto.CatThread) &&
		ev.PPID != 0 && ev.PPID != ev.PID &&
		strings.EqualFold(ev.Action, "write") {
		return true
	}
	return false
}

// isPersistence reports on autostart / service / scheduled-task behaviour.
func isPersistence(ev proto.BehaviorEvent) bool {
	if strings.HasPrefix(strings.ToUpper(ev.Technique), "T1547") ||
		strings.HasPrefix(strings.ToUpper(ev.Technique), "T1543") ||
		strings.HasPrefix(strings.ToUpper(ev.Technique), "T1053") {
		return true
	}
	if ev.Category == proto.CatRegistry && strings.EqualFold(ev.Action, "setvalue") &&
		strings.Contains(strings.ToLower(ev.Target), "currentversion\\run") {
		return true
	}
	if ev.Category == proto.CatService && strings.Contains(strings.ToLower(ev.API), "createservice") {
		return true
	}
	return false
}
