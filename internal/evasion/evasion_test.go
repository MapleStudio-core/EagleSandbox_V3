// Package evasion — engine, rules, and correlation tests.
//
// The central contract verified here is that the indexed/compiled Scan path
// produces results *identical* to the naive O(events x rules) reference
// matcher (evMatch/lineageHit), including edge cases (case folding, "all"
// mode, unknown ops, invalid regex, unusual field names, empty events).
package evasion

import (
	"reflect"
	"strings"
	"testing"

	"github.com/eaglesandbox/eaglesandbox/internal/ioa"
	"github.com/eaglesandbox/eaglesandbox/internal/proto"
)

// naiveScan is the reference implementation: a full cross product of events
// and rules using the original evMatch/lineageHit helpers.
func naiveScan(rules []DetectionRule, events []proto.BehaviorEvent) []Finding {
	evs := append([]proto.BehaviorEvent(nil), events...)
	sortEvents(evs)

	type acc struct {
		seqs     []int64
		first    int64
		evidence []string
	}
	hits := make([]*acc, len(rules))
	for i := range hits {
		hits[i] = &acc{}
	}
	for _, ev := range evs {
		for i, rule := range rules {
			matched := false
			if rule.Lineage != nil {
				matched = lineageHit(rule.Lineage, ev)
			} else {
				matched = evMatch(rule.Match, ev)
			}
			if !matched {
				continue
			}
			a := hits[i]
			if len(a.seqs) == 0 {
				a.first = ev.Timestamp
			}
			a.seqs = append(a.seqs, ev.Seq)
			a.evidence = append(a.evidence, evEvidence(ev))
		}
	}
	var out []Finding
	for i, rule := range rules {
		a := hits[i]
		if len(a.seqs) == 0 {
			continue
		}
		ev := a.evidence[0]
		if len(a.evidence) > 1 {
			ev = a.evidence[0] + " (+ " + itoa(len(a.evidence)-1) + " more)"
		}
		out = append(out, Finding{
			RuleID:             rule.ID,
			RuleName:           rule.Name,
			Tactic:             rule.Tactic,
			Technique:          rule.Technique,
			Category:           rule.Category,
			Severity:           rule.Severity,
			Description:        rule.Description,
			FirstSeen:          a.first,
			Evidence:           ev,
			EventSeqs:          a.seqs,
			RecommendedControl: rule.RecommendedControl,
		})
	}
	return out
}

func TestSortEventsOrderedAndStable(t *testing.T) {
	evs := []proto.BehaviorEvent{
		{Seq: 1, Timestamp: 10, API: "A"},
		{Seq: 9, Timestamp: 5, API: "B"},
		{Seq: 1, Timestamp: 10, API: "C"},
		{Seq: 1, Timestamp: 10, API: "D"},
		{Seq: 2, Timestamp: 10, API: "E"},
	}
	sortEvents(evs)

	wantOrder := []string{"B", "A", "C", "D", "E"}
	for i, w := range wantOrder {
		if evs[i].API != w {
			t.Fatalf("position %d: got API %s, want %s (full: %+v)", i, evs[i].API, w, evs)
		}
	}
	for i := 1; i < len(evs); i++ {
		if evs[i].Timestamp < evs[i-1].Timestamp {
			t.Fatalf("not sorted by timestamp at %d", i)
		}
		if evs[i].Timestamp == evs[i-1].Timestamp && evs[i].Seq < evs[i-1].Seq {
			t.Fatalf("not sorted by seq within equal timestamps at %d", i)
		}
	}
}

// edgeRules exercise matcher paths that the built-in set does not cover:
// category buckets, equals+all mode, invalid regex, unknown op, unknown field
// name, and triple-constraint matching.
func edgeRules() []DetectionRule {
	return []DetectionRule{
		{
			ID: "TEST-A", Name: "category bucket", Severity: "low", Category: CatVMCheck,
			Description: "t", RecommendedControl: "t",
			Match: ioa.Matcher{Category: proto.CatRegistry, Op: "contains", Value: "Foo"},
		},
		{
			ID: "TEST-B", Name: "equals all mode", Severity: "low", Category: CatVMCheck,
			Description: "t", RecommendedControl: "t",
			Match: ioa.Matcher{API: "SomeAPI", Op: "equals", Field: "target", Values: []string{"x", "X"}, Mode: "all"},
		},
		{
			ID: "TEST-C", Name: "invalid regex never matches", Severity: "low", Category: CatVMCheck,
			Description: "t", RecommendedControl: "t",
			Match: ioa.Matcher{Op: "regex", Field: "detail", Value: "bad([["},
		},
		{
			ID: "TEST-D", Name: "unknown op falls back to contains", Severity: "low", Category: CatVMCheck,
			Description: "t", RecommendedControl: "t",
			Match: ioa.Matcher{Op: "weirdop", Value: "ABC"},
		},
		{
			ID: "TEST-E", Name: "unknown field name defaults to detail", Severity: "low", Category: CatVMCheck,
			Description: "t", RecommendedControl: "t",
			Match: ioa.Matcher{Field: "category", Op: "contains", Value: "file"},
		},
		{
			ID: "TEST-F", Name: "triple constraint suffix", Severity: "low", Category: CatVMCheck,
			Description: "t", RecommendedControl: "t",
			Match: ioa.Matcher{Category: proto.CatProcess, API: "CreateProcessW", Action: "Create", Op: "suffix", Field: "target", Value: ".EXE"},
		},
		{
			ID: "TEST-G", Name: "prefix any mode", Severity: "low", Category: CatVMCheck,
			Description: "t", RecommendedControl: "t",
			Match: ioa.Matcher{Op: "prefix", Field: "pname", Values: []string{"SVCH", "lsass"}, Mode: "any"},
		},
	}
}

func TestIndexedScanMatchesNaiveScan(t *testing.T) {
	rules := append(BuiltinRules(), edgeRules()...)
	events := []proto.BehaviorEvent{
		{Seq: 1, Timestamp: 100, Category: proto.CatRegistry, API: "RegOpenKeyExW", ProcessName: "a.exe", Action: "open", Target: `HKLM\Software\Foo`},
		{Seq: 2, Timestamp: 200, Category: proto.CatMisc, API: "SomeAPI", ProcessName: "b.exe", Action: "query", Target: "x", Detail: "zz"},
		{Seq: 3, Timestamp: 300, Category: proto.CatMisc, API: "X", ProcessName: "c.exe", Action: "q", Detail: "detail bad([[ more"},
		{Seq: 4, Timestamp: 400, Category: proto.CatFile, API: "ReadFile", ProcessName: "d.exe", Action: "read", Detail: "has abc inside"},
		{Seq: 5, Timestamp: 500, Category: proto.CatFile, API: "ReadFile", ProcessName: "e.exe", Action: "read", Detail: "profile file.txt"},
		{Seq: 6, Timestamp: 600, Category: proto.CatProcess, API: "CreateProcessW", ProcessName: "f.exe", Action: "CREATE", Target: `C:\Windows\System32\cmd.exe`},
		{Seq: 7, Timestamp: 700, Category: proto.CatProcess, API: "CreateToolhelp32Snapshot", ProcessName: "SVCHOST.EXE", Action: "query", Detail: "snapshot"},
		{Seq: 8, Timestamp: 700, Category: proto.CatAntiAnalysis, API: "IsDebuggerPresent", ProcessName: "g.exe", Action: "query"},
		{Seq: 9, Timestamp: 700, Category: proto.CatAntiAnalysis, API: "IsDebuggerPresent", ProcessName: "g.exe", Action: "query"},
		{Seq: 10, Timestamp: 800, Category: proto.CatAntiAnalysis, API: "Sleep", ProcessName: "h.exe", Action: "stall", Detail: "ms=30000"},
		{Seq: 11, Timestamp: 900, Category: proto.CatAntiAnalysis, API: "sleep", ProcessName: "h.exe", Action: "STALL", Detail: "ms=15000"},
		{Seq: 12, Timestamp: 1000, Category: proto.CatProcess, API: "CreateProcessW", ProcessName: "WINWORD.EXE", Action: "create", Target: `"C:\Windows\System32\cmd.exe" /c whoami`},
		{Seq: 13, Timestamp: 1100, Category: proto.CatMisc, API: "cpuid", ProcessName: "i.exe", Action: "query", Detail: "leaf 0x40000000 vendor=KVMKVMKVM"},
		{Seq: 14, Timestamp: 1200, Category: proto.CatMemory, API: "DeviceIoControl", ProcessName: "j.exe", Action: "ioctl", Target: `\\.\vmci`, Detail: "vmware backdoor port 0x5658 magic 0x56425856"},
		{Seq: 15, Timestamp: 1300, Category: proto.CatMisc},
		{Seq: 16, Timestamp: 1400, Category: proto.CatAntiAnalysis, API: "GetTickCount64", ProcessName: "k.exe", Action: "query", Detail: "calls=99 probe repeat"},
	}

	got := NewEngine(rules).Scan(events)
	want := naiveScan(rules, events)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("indexed Scan diverged from naive scan:\ngot  %+v\nwant %+v", got, want)
	}
	// Sanity: the reference run must actually have produced findings,
	// otherwise the equality above could be vacuously true.
	if len(want) < 10 {
		t.Fatalf("expected a rich reference result set, got %d findings", len(want))
	}
}

func TestNewRulesHitAndMiss(t *testing.T) {
	eng := NewEngine(BuiltinRules())
	cases := []struct {
		name string
		id   string
		ev   proto.BehaviorEvent
		want bool
	}{
		{"029 cpuid kvm", "EAGLE-EV-029", proto.BehaviorEvent{Category: proto.CatMisc, API: "cpuid", Action: "query", Detail: "leaf 0x40000000 vendor=KVMKVMKVM"}, true},
		{"029 benign miss", "EAGLE-EV-029", proto.BehaviorEvent{Category: proto.CatFile, API: "ReadFile", ProcessName: "notepad.exe", Action: "read", Target: `C:\data\notes.txt`, Detail: "read 512 bytes"}, false},
		{"030 backdoor", "EAGLE-EV-030", proto.BehaviorEvent{Category: proto.CatMemory, API: "DeviceIoControl", Action: "ioctl", Detail: "vmware backdoor port 0x5658"}, true},
		{"031 vmmdev", "EAGLE-EV-031", proto.BehaviorEvent{Category: proto.CatMemory, API: "DeviceIoControl", Action: "ioctl", Detail: "VMMDev magic 0x74056281"}, true},
		{"032 firmware table", "EAGLE-EV-032", proto.BehaviorEvent{Category: proto.CatMisc, API: "GetSystemFirmwareTable", Action: "query", Detail: "provider=RSMB"}, true},
		{"032 api constraint miss", "EAGLE-EV-032", proto.BehaviorEvent{Category: proto.CatMisc, API: "NtQuerySystemInformation", Action: "query", Detail: "rsmb"}, false},
		{"033 bios registry", "EAGLE-EV-033", proto.BehaviorEvent{Category: proto.CatRegistry, API: "RegOpenKeyExW", Action: "open", Target: `HKLM\HARDWARE\DESCRIPTION\System\BIOS`}, true},
		{"034 bios date", "EAGLE-EV-034", proto.BehaviorEvent{Category: proto.CatWmi, API: "ExecQuery", Action: "exec", Target: `SELECT SystemBiosDate FROM Win32_BIOS`}, true},
		{"035 disk capacity", "EAGLE-EV-035", proto.BehaviorEvent{Category: proto.CatFile, API: "DeviceIoControl", Action: "ioctl", Detail: "IOCTL_DISK_GET_LENGTH_INFO size=0"}, true},
		{"036 low ram", "EAGLE-EV-036", proto.BehaviorEvent{Category: proto.CatMisc, API: "GlobalMemoryStatusEx", Action: "query", Detail: "ullTotalPhys=1073741824"}, true},
		{"037 battery", "EAGLE-EV-037", proto.BehaviorEvent{Category: proto.CatAntiAnalysis, API: "GetSystemPowerStatus", Action: "query", Detail: "BatteryLifePercent=-1"}, true},
		{"038 audio", "EAGLE-EV-038", proto.BehaviorEvent{Category: proto.CatMisc, API: "waveInGetNumDevs", Action: "query"}, true},
		{"039 printers", "EAGLE-EV-039", proto.BehaviorEvent{Category: proto.CatMisc, API: "EnumPrintersW", Action: "query", Detail: "EnumPrinters level 2: 0 printers"}, true},
		{"040 usb", "EAGLE-EV-040", proto.BehaviorEvent{Category: proto.CatMisc, API: "SetupDiGetClassDevsW", Action: "query", Detail: "class GUID_DEVCLASS_USB count=0"}, true},
		{"041 resolution", "EAGLE-EV-041", proto.BehaviorEvent{Category: proto.CatMisc, API: "GetSystemMetrics", Action: "query", Detail: "SM_CXSCREEN=800"}, true},
		{"042 process count", "EAGLE-EV-042", proto.BehaviorEvent{Category: proto.CatProcess, API: "CreateToolhelp32Snapshot", Action: "query", Detail: "processes=4"}, true},
		{"043 prefetch", "EAGLE-EV-043", proto.BehaviorEvent{Category: proto.CatFile, API: "FindFirstFileW", Action: "enumerate", Target: `C:\Windows\Prefetch\*`}, true},
		{"044 exception probe", "EAGLE-EV-044", proto.BehaviorEvent{Category: proto.CatMemory, API: "SetUnhandledExceptionFilter", Action: "set"}, true},
		{"045 int 2c", "EAGLE-EV-045", proto.BehaviorEvent{Category: proto.CatMisc, API: "cpu", Action: "exec", Detail: "int 2c trap raised"}, true},
		{"046 ntglobalflag", "EAGLE-EV-046", proto.BehaviorEvent{Category: proto.CatMisc, API: "NtQueryInformationProcess", Action: "query", Detail: "PEB read NtGlobalFlag=0x68"}, true},
		{"047 debug object", "EAGLE-EV-047", proto.BehaviorEvent{Category: proto.CatMisc, API: "NtQueryInformationProcess", Action: "query", Detail: "ProcessDebugObjectHandle"}, true},
		{"048 hide from debugger", "EAGLE-EV-048", proto.BehaviorEvent{Category: proto.CatThread, API: "NtSetInformationThread", Action: "set", Detail: "ThreadHideFromDebugger"}, true},
		{"048 miss other class", "EAGLE-EV-048", proto.BehaviorEvent{Category: proto.CatThread, API: "NtSetInformationThread", Action: "set", Detail: "ThreadPriority"}, false},
		{"049 hammering", "EAGLE-EV-049", proto.BehaviorEvent{Category: proto.CatAntiAnalysis, API: "rdtsc", Action: "query", Detail: "calls=99"}, true},
		{"049 miss low count", "EAGLE-EV-049", proto.BehaviorEvent{Category: proto.CatAntiAnalysis, API: "rdtsc", Action: "query", Detail: "calls=3"}, false},
		{"050 pipe", "EAGLE-EV-050", proto.BehaviorEvent{Category: proto.CatFile, API: "CreateFileW", Action: "open", Target: `\\.\pipe\vmware-vmx-0`}, true},
		{"051 mutex", "EAGLE-EV-051", proto.BehaviorEvent{Category: proto.CatSync, API: "OpenMutexW", Action: "open", Target: `Global\VMToolsHook`}, true},
		{"052 guest utility", "EAGLE-EV-052", proto.BehaviorEvent{Category: proto.CatProcess, API: "CreateProcessW", Action: "create", Target: `"C:\Program Files\Oracle\VirtualBox\VBoxControl.exe" showvminfo`}, true},
		{"053 mac bit", "EAGLE-EV-053", proto.BehaviorEvent{Category: proto.CatNetwork, API: "GetAdaptersAddresses", Action: "query", Detail: "MAC locally administered bit set"}, true},
		{"054 grace period", "EAGLE-EV-054", proto.BehaviorEvent{Category: proto.CatRegistry, API: "RegQueryValueExW", Action: "query", Detail: "grace period remaining days"}, true},
		{"055 timezone", "EAGLE-EV-055", proto.BehaviorEvent{Category: proto.CatMisc, API: "GetDynamicTimeZoneInformation", Action: "query"}, true},
		{"056 tick vs boot", "EAGLE-EV-056", proto.BehaviorEvent{Category: proto.CatAntiAnalysis, API: "GetTickCount64", Action: "query", Detail: "tick=120000"}, true},
		{"057 sgdt", "EAGLE-EV-057", proto.BehaviorEvent{Category: proto.CatMisc, API: "cpu", Action: "exec", Detail: "sgdt: gdt base read"}, true},
		{"058 sldt", "EAGLE-EV-058", proto.BehaviorEvent{Category: proto.CatMisc, API: "cpu", Action: "exec", Detail: "sldt selector=0"}, true},
		{"059 io port", "EAGLE-EV-059", proto.BehaviorEvent{Category: proto.CatMisc, API: "cpu", Action: "exec", Detail: "inp(0x92)"}, true},
		{"060 vmci device", "EAGLE-EV-060", proto.BehaviorEvent{Category: proto.CatFile, API: "CreateFileW", Action: "open", Target: `\\.\vmci`}, true},
		{"061 wmi hypervisor", "EAGLE-EV-061", proto.BehaviorEvent{Category: proto.CatWmi, API: "ExecQuery", Action: "exec", Target: `SELECT HypervisorPresent FROM Win32_ComputerSystem`}, true},
		{"062 enum tree", "EAGLE-EV-062", proto.BehaviorEvent{Category: proto.CatRegistry, API: "RegOpenKeyExW", Action: "open", Target: `HKLM\SYSTEM\CurrentControlSet\Enum\SCSI`}, true},
		{"063 gpu fingerprint", "EAGLE-EV-063", proto.BehaviorEvent{Category: proto.CatMisc, API: "EnumDisplayDevices", Action: "query", Detail: "Basic Display Adapter"}, true},
		{"064 raw input", "EAGLE-EV-064", proto.BehaviorEvent{Category: proto.CatMisc, API: "GetMouseMovePointsEx", Action: "query"}, true},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			tc.ev.Seq = 1
			tc.ev.Timestamp = 1
			if tc.ev.ProcessName == "" {
				tc.ev.ProcessName = "probe.exe"
			}
			found := false
			for _, f := range eng.Scan([]proto.BehaviorEvent{tc.ev}) {
				if f.RuleID == tc.id {
					found = true
					break
				}
			}
			if found != tc.want {
				t.Fatalf("rule %s matched=%v, want %v (event %+v)", tc.id, found, tc.want, tc.ev)
			}
		})
	}
}

func TestBenignEventProducesNothing(t *testing.T) {
	eng := NewEngine(BuiltinRules())
	ev := proto.BehaviorEvent{
		Seq: 1, Timestamp: 1, Category: proto.CatFile, API: "ReadFile",
		ProcessName: "notepad.exe", Action: "read",
		Target: `C:\data\notes.txt`, Detail: "read 512 bytes",
	}
	if got := eng.Scan([]proto.BehaviorEvent{ev}); len(got) != 0 {
		t.Fatalf("benign event produced findings: %+v", got)
	}
}

func TestLineageRules(t *testing.T) {
	eng := NewEngine(BuiltinRules())
	cases := []struct {
		name string
		ev   proto.BehaviorEvent
		id   string
		want bool
	}{
		{"word spawns cmd", proto.BehaviorEvent{Category: proto.CatProcess, API: "CreateProcessW", ProcessName: "WINWORD.EXE", Action: "create", Target: `C:\Windows\System32\cmd.exe /c whoami`}, "EAGLE-EV-013", true},
		{"word non-create", proto.BehaviorEvent{Category: proto.CatProcess, API: "CreateProcessW", ProcessName: "winword.exe", Action: "open", Target: `C:\Windows\System32\cmd.exe`}, "EAGLE-EV-013", false},
		{"chrome spawns cmd", proto.BehaviorEvent{Category: proto.CatProcess, API: "CreateProcessW", ProcessName: "chrome.exe", Action: "Create", Target: `C:\Windows\System32\cmd.exe /c whoami`}, "EAGLE-EV-014", true},
		{"services spawns ps", proto.BehaviorEvent{Category: proto.CatProcess, API: "CreateProcessW", ProcessName: "services.exe", Action: "create", Target: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -nop`}, "EAGLE-EV-016", true},
		{"explorer spawns word", proto.BehaviorEvent{Category: proto.CatProcess, API: "CreateProcessW", ProcessName: "explorer.exe", Action: "create", Target: `C:\Program Files\Microsoft Office\WINWORD.EXE`}, "EAGLE-EV-015", false},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			tc.ev.Seq = 1
			tc.ev.Timestamp = 1
			found := false
			for _, f := range eng.Scan([]proto.BehaviorEvent{tc.ev}) {
				if f.RuleID == tc.id {
					found = true
				}
			}
			if found != tc.want {
				t.Fatalf("lineage rule %s matched=%v want %v", tc.id, found, tc.want)
			}
		})
	}
}

func mkFinding(id string, cat Category, sev string, nseq int) Finding {
	seqs := make([]int64, nseq)
	for i := range seqs {
		seqs[i] = int64(i + 1)
	}
	return Finding{RuleID: id, Category: cat, Severity: sev, EventSeqs: seqs}
}

func TestScoreMonotonicAndVerdicts(t *testing.T) {
	c := Score(nil)
	if c.Index != 0 || c.Verdict != "clean" {
		t.Fatalf("empty score: got index %d verdict %s", c.Index, c.Verdict)
	}

	// A ladder of increasingly severe / diverse findings must never lower
	// the index, and must eventually reach the top verdict.
	ladder := []Finding{
		mkFinding("r1", CatVMCheck, "low", 1),
		mkFinding("r2", CatVMCheck, "medium", 2),
		mkFinding("r3", CatDebuggerCheck, "high", 3),
		mkFinding("r4", CatTimingEvasion, "high", 4),
		mkFinding("r5", CatUserActivity, "critical", 5),
		mkFinding("r6", CatHostFingerprint, "critical", 6),
		mkFinding("r7", CatAnalysisTool, "critical", 7),
	}
	prev := -1
	var verdicts []string
	for i := range ladder {
		sc := Score(ladder[:i+1])
		if sc.Index < prev {
			t.Fatalf("score not monotonic at prefix %d: %d < %d", i+1, sc.Index, prev)
		}
		if sc.Index > 100 || sc.Index < 0 {
			t.Fatalf("index out of range: %d", sc.Index)
		}
		prev = sc.Index
		verdicts = append(verdicts, sc.Verdict)
	}
	if verdicts[len(verdicts)-1] != "evasive" {
		t.Fatalf("top of ladder should be evasive, got %s (%+v)", verdicts[len(verdicts)-1], Score(ladder))
	}
	if s := Score(ladder[:1]); s.Verdict != "clean" {
		t.Fatalf("single low finding should be clean, got %s", s.Verdict)
	}
	if s := Score([]Finding{mkFinding("h", CatVMCheck, "high", 1)}); s.Verdict != "suspect" {
		t.Fatalf("single high finding should be suspect, got %s (index %d)", s.Verdict, s.Index)
	}
	// Category statistics rollup.
	sc := Score([]Finding{mkFinding("a", CatVMCheck, "high", 2), mkFinding("b", CatVMCheck, "low", 1)})
	if sc.DistinctCategories != 1 || sc.Categories[CatVMCheck].Findings != 2 || sc.Categories[CatVMCheck].Events != 3 {
		t.Fatalf("bad category stats: %+v", sc.Categories)
	}
	// Heavy input clamps at 100.
	var many []Finding
	for i := 0; i < 20; i++ {
		many = append(many, mkFinding("c", CatVMCheck, "critical", 10))
	}
	if s := Score(many); s.Index != 100 {
		t.Fatalf("expected clamped index 100, got %d", s.Index)
	}
}

func TestDetectBursts(t *testing.T) {
	burst := []proto.BehaviorEvent{
		{Seq: 1, Timestamp: 1_000_000, Category: proto.CatAntiAnalysis, API: "IsDebuggerPresent", ProcessName: "p.exe", Action: "query"},
		{Seq: 2, Timestamp: 1_050_000, Category: proto.CatAntiAnalysis, API: "GetForegroundWindow", ProcessName: "p.exe", Action: "query"},
		{Seq: 3, Timestamp: 1_100_000, Category: proto.CatAntiAnalysis, API: "rdtsc", ProcessName: "p.exe", Action: "query"},
	}
	got := DetectBursts(burst, 3, 500)
	if len(got) != 1 {
		t.Fatalf("expected one burst, got %d: %+v", len(got), got)
	}
	f := got[0]
	if f.RuleID != "EAGLE-EV-BURST" {
		t.Fatalf("bad synthetic rule id: %s", f.RuleID)
	}
	if len(f.EventSeqs) != 3 || f.Severity != "high" {
		t.Fatalf("bad burst finding: %+v", f)
	}

	// Too few categories for the requested minimum: no burst.
	if got := DetectBursts(burst, 4, 500); len(got) != 0 {
		t.Fatalf("expected no burst with minCats=4, got %+v", got)
	}

	// Same probes, spread far apart in time: no burst.
	spread := []proto.BehaviorEvent{
		{Seq: 1, Timestamp: 1_000_000, Category: proto.CatAntiAnalysis, API: "IsDebuggerPresent", ProcessName: "p.exe", Action: "query"},
		{Seq: 2, Timestamp: 11_000_000, Category: proto.CatAntiAnalysis, API: "GetForegroundWindow", ProcessName: "p.exe", Action: "query"},
		{Seq: 3, Timestamp: 21_000_000, Category: proto.CatAntiAnalysis, API: "rdtsc", ProcessName: "p.exe", Action: "query"},
	}
	if got := DetectBursts(spread, 3, 500); len(got) != 0 {
		t.Fatalf("expected no burst across 20 s, got %+v", got)
	}

	// Benign events never classify as probes.
	benign := []proto.BehaviorEvent{
		{Seq: 1, Timestamp: 1_000_000, Category: proto.CatFile, API: "ReadFile", ProcessName: "notepad.exe", Action: "read", Target: `C:\a.txt`, Detail: "read 10 bytes"},
		{Seq: 2, Timestamp: 1_010_000, Category: proto.CatFile, API: "WriteFile", ProcessName: "notepad.exe", Action: "write", Target: `C:\a.txt`, Detail: "write 10 bytes"},
	}
	if got := DetectBursts(benign, 2, 1000); len(got) != 0 {
		t.Fatalf("expected no burst from benign traffic, got %+v", got)
	}

	// Degenerate parameters are rejected.
	if got := DetectBursts(burst, 3, 0); got != nil {
		t.Fatalf("zero window must yield no bursts, got %+v", got)
	}
}

func goodProfile() *proto.EnvProfile {
	return &proto.EnvProfile{
		Hostname: "DESKTOP-4K7X2M1", Username: "mark", Domain: "home.lan",
		MacAddress: "3C:22:FB:1A:2B:3C",
		BiosVendor: "American Megatrends Inc.", BiosSerial: "PF1234",
		BoardVendor: "ASUSTeK COMPUTER INC.", BoardProduct: "PRIME B450M-A",
		DiskModel: "WDS500G3X0A", GpuName: "NVIDIA GeForce GTX 1660",
		SystemManufacturer: "ASUS", CpuName: "Intel Core i5-9400F",
		LogicalProcessors: 8, ProcessorCount: 6, RamMB: 8192,
		ScreenWidth: 1920, ScreenHeight: 1080,
		MousePresent: true, KeyboardPresent: true,
		InstalledSoftware: []string{"Chrome", "Office", "VLC"},
		SystemLocale:      "en-US",
		UptimeSeconds:     7200,
	}
}

func TestAssess(t *testing.T) {
	pos := Assess(nil)
	if pos.ProfileApplied || pos.Score != 0 || len(pos.ChecksExposed) != 1 {
		t.Fatalf("nil posture wrong: %+v", pos)
	}
	if pos.ChecksExposed[0] != "no environment profile generated" {
		t.Fatalf("unexpected exposure text: %s", pos.ChecksExposed[0])
	}

	pos = Assess(goodProfile())
	if !pos.ProfileApplied || pos.Score != 100 {
		t.Fatalf("good posture should score 100, got %+v", pos)
	}
	if len(pos.ChecksDefeated) != 6 || len(pos.ChecksExposed) != 0 {
		t.Fatalf("good posture lists wrong: %+v", pos)
	}

	bad := goodProfile()
	bad.Hostname = "WIN-ANALYSIS01"
	bad.MacAddress = "08:00:27:AA:BB:CC"
	bad.BiosVendor = "innotek GmbH"
	bad.LogicalProcessors = 1
	bad.MousePresent = false
	bad.UptimeSeconds = 10
	pos = Assess(bad)
	// Only the "profile applied" control survives on a fully virtual host.
	if pos.HostnameSpoofed || pos.MacSpoofed || pos.BiosSpoofed || pos.ProcessorSpoofed || pos.MouseSpoofed || pos.UptimeRealistic {
		t.Fatalf("bad posture flags should all be false: %+v", pos)
	}
	if pos.Score != 100/7 || len(pos.ChecksExposed) != 6 || len(pos.ChecksDefeated) != 0 {
		t.Fatalf("bad posture rollup wrong: %+v", pos)
	}
}

func TestPostureGaps(t *testing.T) {
	if got := PostureGaps(nil); len(got) != 1 || !strings.Contains(got[0], "no environment profile") {
		t.Fatalf("nil profile gaps wrong: %+v", got)
	}

	good := PostureGaps(goodProfile())
	// A perfect profile still leaves the structural (schema) gaps.
	if len(good) != 9 {
		t.Fatalf("expected 9 structural gaps for a clean profile, got %d: %v", len(good), good)
	}
	for _, g := range good {
		if strings.Contains(g, "profile exposes") || strings.Contains(g, "profile lacks") ||
			strings.Contains(g, "profile hostname") || strings.Contains(g, "profile uptime") {
			t.Fatalf("clean profile should have no conditional gaps: %s", g)
		}
	}

	bad := goodProfile()
	bad.Hostname = "WIN-LAB"
	bad.MacAddress = "08:00:27:AA:BB:CC"
	bad.BiosVendor = "innotek GmbH"
	bad.LogicalProcessors = 1
	bad.RamMB = 1024
	bad.ScreenWidth, bad.ScreenHeight = 800, 600
	bad.MousePresent = false
	bad.UptimeSeconds = 60
	bad.InstalledSoftware = nil
	bad.SystemLocale = ""
	gaps := PostureGaps(bad)
	if len(gaps) <= len(good) {
		t.Fatalf("bad profile should expose more gaps: %v vs %v", gaps, good)
	}
	joined := strings.Join(gaps, "\n")
	for _, want := range []string{
		"hostname", "MAC OUI", "virtualization vendor", "logical cores",
		"2 GB", "small desktop", "mouse or keyboard", "one hour",
		"empty software", "system locale",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("gap list missing %q:\n%s", want, joined)
		}
	}
}

func TestBuiltinRuleSetShape(t *testing.T) {
	rules := BuiltinRules()
	if len(rules) != 64 {
		t.Fatalf("expected 64 builtin rules, got %d", len(rules))
	}
	seen := map[string]bool{}
	knownCats := map[Category]bool{
		CatVMCheck: true, CatDebuggerCheck: true, CatTimingEvasion: true,
		CatUserActivity: true, CatAnalysisTool: true, CatHostFingerprint: true,
		CatParentCheck: true,
	}
	for i, r := range rules {
		wantID := "EAGLE-EV-" + pad3(i+1)
		if r.ID != wantID {
			t.Fatalf("rule %d has ID %s, want %s", i, r.ID, wantID)
		}
		if seen[r.ID] {
			t.Fatalf("duplicate rule id %s", r.ID)
		}
		seen[r.ID] = true
		if r.Name == "" || r.Severity == "" || r.Description == "" || r.RecommendedControl == "" || r.Technique == "" || r.Tactic == "" {
			t.Fatalf("rule %s has empty metadata", r.ID)
		}
		switch r.Severity {
		case "low", "medium", "high", "critical":
		default:
			t.Fatalf("rule %s has bad severity %q", r.ID, r.Severity)
		}
		if !knownCats[r.Category] {
			t.Fatalf("rule %s has unknown category %q", r.ID, r.Category)
		}
		if r.Lineage == nil && len(r.Match.Values) == 0 && r.Match.Value == "" &&
			r.Match.API == "" && r.Match.Action == "" && r.Match.Category == "" {
			t.Fatalf("rule %s has neither lineage nor any matcher constraint", r.ID)
		}
	}
	// Every regex operand must compile (the engine pre-compiles at build time).
	NewEngine(rules) // must not panic
}

func pad3(n int) string {
	s := itoa(n)
	for len(s) < 3 {
		s = "0" + s
	}
	return s
}
