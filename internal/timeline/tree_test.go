// SPDX-License-Identifier: GPL-3.0-only
// This file is part of EagleSandbox.
package timeline

import (
	"testing"

	"github.com/eaglesandbox/eaglesandbox/internal/proto"
)

func ev(seq, ts int64, pid, ppid uint32, name string, cat proto.EventCategory, api, action, target, tech string) proto.BehaviorEvent {
	return proto.BehaviorEvent{
		Seq: seq, Timestamp: ts, PID: pid, PPID: ppid, ProcessName: name,
		Category: cat, API: api, Action: action, Target: target, Technique: tech,
	}
}

func sampleEvents() []proto.BehaviorEvent {
	return []proto.BehaviorEvent{
		ev(1, 1000, 100, 4, "sample.exe", proto.CatProcess, "CreateProcessW", "create", `C:\Windows\System32\cmd.exe`, ""),
		ev(2, 2000, 200, 100, "cmd.exe", proto.CatProcess, "CreateProcessW", "create", `C:\Windows\System32\svchost.exe`, ""),
		ev(3, 3000, 100, 4, "sample.exe", proto.CatMemory, "WriteProcessMemory", "write", "pid 200", "T1055"),
		ev(4, 4000, 200, 100, "cmd.exe", proto.CatRegistry, "RegSetValueEx", "setvalue", `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\evil`, "T1547.001"),
		ev(5, 5000, 300, 999, "ghost.exe", proto.CatNetwork, "InternetOpenUrlW", "open", "http://example.invalid/a", ""),
		ev(6, 6000, 100, 4, "sample.exe", proto.CatNetwork, "WinHttpSendRequest", "send", "10.0.0.1", "T1071.001"),
		ev(7, 7000, 200, 100, "cmd.exe", proto.CatFile, "CreateFileW", "write", `C:\Users\me\x.dat`, ""),
	}
}

func TestBuildTree(t *testing.T) {
	tests := []struct {
		name       string
		events     []proto.BehaviorEvent
		wantRoots  []uint32
		wantKids   map[uint32][]uint32
		wantOrphan map[uint32]bool
	}{
		{
			name:      "empty stream yields no roots",
			events:    nil,
			wantRoots: nil,
			wantKids:  map[uint32][]uint32{},
		},
		{
			name:      "parent chain links and orphan mounts at root",
			events:    sampleEvents(),
			wantRoots: []uint32{100, 300},
			wantKids:  map[uint32][]uint32{100: {200}},
			// pid 100's parent (4) and pid 300's parent (999) are never observed,
			// so both mount at the root as orphans.
			wantOrphan: map[uint32]bool{300: true, 100: true},
		},
		{
			name: "pid without parent id is a plain root",
			events: []proto.BehaviorEvent{
				ev(1, 500, 7, 0, "solo.exe", proto.CatMisc, "X", "", "", ""),
			},
			wantRoots:  []uint32{7},
			wantKids:   map[uint32][]uint32{},
			wantOrphan: map[uint32]bool{7: false},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			roots := BuildTree(tt.events)
			var gotRoots []uint32
			for _, r := range roots {
				gotRoots = append(gotRoots, r.PID)
			}
			if !equalUints(gotRoots, tt.wantRoots) {
				t.Fatalf("roots = %v, want %v", gotRoots, tt.wantRoots)
			}
			for _, r := range roots {
				checkNode(t, r, tt.wantKids, tt.wantOrphan)
			}
		})
	}
}

func checkNode(t *testing.T, n *Node, wantKids map[uint32][]uint32, wantOrphan map[uint32]bool) {
	t.Helper()
	var kids []uint32
	for _, c := range n.Children {
		kids = append(kids, c.PID)
		checkNode(t, c, wantKids, wantOrphan)
	}
	if wk, ok := wantKids[n.PID]; ok && !equalUints(kids, wk) {
		t.Errorf("children of %d = %v, want %v", n.PID, kids, wk)
	}
	if wo, ok := wantOrphan[n.PID]; ok && n.Orphan != wo {
		t.Errorf("node %d orphan = %v, want %v", n.PID, n.Orphan, wo)
	}
}

func TestNodeFields(t *testing.T) {
	roots := BuildTree(sampleEvents())
	byPID := map[uint32]*Node{}
	var walk func(ns []*Node)
	walk = func(ns []*Node) {
		for _, n := range ns {
			byPID[n.PID] = n
			walk(n.Children)
		}
	}
	walk(roots)

	tests := []struct {
		pid        uint32
		wantPPID   uint32
		wantName   string
		wantFirst  int64
		wantEvents int
	}{
		{100, 4, "sample.exe", 1000, 3},
		{200, 100, "cmd.exe", 2000, 3},
		{300, 999, "ghost.exe", 5000, 1},
	}
	for _, tt := range tests {
		n := byPID[tt.pid]
		if n == nil {
			t.Fatalf("pid %d missing from tree", tt.pid)
		}
		if n.PPID != tt.wantPPID || n.Name != tt.wantName || n.FirstExec != tt.wantFirst || n.EventCount != tt.wantEvents {
			t.Errorf("pid %d: ppid=%d name=%q first=%d count=%d; want %d/%q/%d/%d",
				n.PID, n.PPID, n.Name, n.FirstExec, n.EventCount, tt.wantPPID, tt.wantName, tt.wantFirst, tt.wantEvents)
		}
	}
}

func TestProcessSummary(t *testing.T) {
	sums := ProcessSummary(sampleEvents())
	tests := []struct {
		pid         uint32
		wantCount   int
		wantFirst   int64
		wantLast    int64
		wantInject  bool
		wantPersist bool
		wantNet     bool
		wantCat     map[string]int
	}{
		{pid: 100, wantCount: 3, wantFirst: 1000, wantLast: 6000, wantInject: true, wantNet: true,
			wantCat: map[string]int{"process": 1, "memory": 1, "network": 1}},
		{pid: 200, wantCount: 3, wantFirst: 2000, wantLast: 7000, wantPersist: true,
			wantCat: map[string]int{"process": 1, "registry": 1, "file": 1}},
		{pid: 300, wantCount: 1, wantFirst: 5000, wantLast: 5000, wantNet: true,
			wantCat: map[string]int{"network": 1}},
	}
	for _, tt := range tests {
		s, ok := sums[tt.pid]
		if !ok {
			t.Fatalf("summary for pid %d missing", tt.pid)
		}
		if s.EventCount != tt.wantCount || s.FirstTs != tt.wantFirst || s.LastTs != tt.wantLast {
			t.Errorf("pid %d: count=%d first=%d last=%d; want %d/%d/%d",
				tt.pid, s.EventCount, s.FirstTs, s.LastTs, tt.wantCount, tt.wantFirst, tt.wantLast)
		}
		if s.HasInjection != tt.wantInject || s.HasPersistence != tt.wantPersist || s.HasNetwork != tt.wantNet {
			t.Errorf("pid %d: inject=%v persist=%v net=%v; want %v/%v/%v",
				tt.pid, s.HasInjection, s.HasPersistence, s.HasNetwork, tt.wantInject, tt.wantPersist, tt.wantNet)
		}
		for cat, want := range tt.wantCat {
			if s.Categories[cat] != want {
				t.Errorf("pid %d category %q = %d, want %d", tt.pid, cat, s.Categories[cat], want)
			}
		}
		if tt.wantInject && s.FirstInjection != 3000 {
			t.Errorf("pid %d FirstInjection = %d, want 3000", tt.pid, s.FirstInjection)
		}
		if tt.wantPersist && s.FirstPersist != 4000 {
			t.Errorf("pid %d FirstPersist = %d, want 4000", tt.pid, s.FirstPersist)
		}
		if tt.wantNet && s.FirstNetwork == 0 {
			t.Errorf("pid %d FirstNetwork = 0, want non-zero", tt.pid)
		}
	}
}

func TestKeyBehaviourClassification(t *testing.T) {
	tests := []struct {
		name        string
		event       proto.BehaviorEvent
		wantInject  bool
		wantPersist bool
	}{
		{
			name:       "remote thread counts as injection",
			event:      ev(1, 10, 5, 1, "a.exe", proto.CatThread, "CreateRemoteThread", "create", "pid 9", ""),
			wantInject: true,
		},
		{
			name:       "t1055 tag counts as injection",
			event:      ev(1, 10, 5, 1, "a.exe", proto.CatMisc, "Whatever", "", "", "T1055.004"),
			wantInject: true,
		},
		{
			name:        "run key setvalue counts as persistence",
			event:       ev(1, 10, 5, 1, "a.exe", proto.CatRegistry, "RegSetValueEx", "setvalue", `HKCU\...\CurrentVersion\Run\x`, ""),
			wantPersist: true,
		},
		{
			name:        "service creation counts as persistence",
			event:       ev(1, 10, 5, 1, "a.exe", proto.CatService, "CreateServiceW", "create", "EvilSvc", ""),
			wantPersist: true,
		},
		{
			name:  "plain file write is neither",
			event: ev(1, 10, 5, 1, "a.exe", proto.CatFile, "CreateFileW", "write", `C:\tmp\a`, ""),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isInjection(tt.event); got != tt.wantInject {
				t.Errorf("isInjection = %v, want %v", got, tt.wantInject)
			}
			if got := isPersistence(tt.event); got != tt.wantPersist {
				t.Errorf("isPersistence = %v, want %v", got, tt.wantPersist)
			}
		})
	}
}

func equalUints(a, b []uint32) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
