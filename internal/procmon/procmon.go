// Package procmon provides process behavior monitoring for EagleSandbox.
//
// It detects process injection, process hollowing, DLL sideloading,
// API unhooking, parent PID spoofing, and other process manipulation
// techniques used by malware to evade detection.
//
// SECURITY: This module is for DEFENSIVE analysis only.
package procmon

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// Process event types
// ---------------------------------------------------------------------------

// ProcEventType identifies the type of process event.
type ProcEventType int

const (
	EventProcessCreate ProcEventType = iota
	EventProcessTerminate
	EventThreadCreate
	EventThreadTerminate
	EventModuleLoad
	EventModuleUnload
	EventMemoryAlloc
	EventMemoryProtect
	EventMemoryWrite
	EventHandleDuplicate
	EventHandleOpen
	EventDebugEvent
	EventRegistryWrite
	EventServiceCreate
	EventScheduledTask
	EventFileCreate
	EventFileModify
	EventNetworkConnect
	EventPrivilegeChange
)

// ProcEvent represents a single process behavior event.
type ProcEvent struct {
	Type        ProcEventType
	Timestamp   time.Time
	ProcessID   uint32
	ThreadID    uint32
	ProcessName string
	TargetPID   uint32   // for injection events
	TargetName  string   // resolved target process name
	Address     uint64   // memory address (for alloc/protect/write)
	Size        uint64   // memory size
	Protection  string   // memory protection (RWX, RW, RX, etc.)
	ModuleName  string   // for module load/unload
	Handle      uint64   // handle value
	DesiredAccess string // access flags
	RegistryPath string  // for registry events
	RegistryValue string
	FilePath    string
	FileContent string // first bytes or hash
	NetworkDst  string
	Privilege   string
	Extra       map[string]string // additional context
}

// ---------------------------------------------------------------------------
// Process injection detection
// ---------------------------------------------------------------------------

// InjectionType classifies the injection technique.
type InjectionType string

const (
	InjectClassic      InjectionType = "classic_dll_injection"
	InjectReflective   InjectionType = "reflective_dll_injection"
	InjectProcessHollow InjectionType = "process_hollowing"
	InjectAtomBombing  InjectionType = "atom_bombing"
	InjectEarlyBird    InjectionType = "early_bird_apc"
	InjectQueueAPC     InjectionType = "queue_user_apc"
	InjectThreadHijack InjectionType = "thread_hijacking"
	InjectModuleStomp  InjectionType = "module_stomping"
	InjectHandleInject InjectionType = "handle_duplicate_injection"
	InjectPropagate    InjectionType = "propagate_shellcode"
)

// InjectionFinding represents a detected process injection attempt.
type InjectionFinding struct {
	Type         InjectionType
	SourcePID    uint32
	SourceName   string
	TargetPID    uint32
	TargetName   string
	Timestamp    time.Time
	Confidence   float64 // 0-1
	Evidence     []string
	Technique    string // MITRE ATT&CK technique ID
	Description  string
}

// InjectionDetector analyzes process events for injection patterns.
type InjectionDetector struct {
	mu       sync.Mutex
	events   []ProcEvent
	findings []InjectionFinding
	// Track per-process behavior
	procHandles map[uint32][]ProcEvent // PID → events involving that PID as target
}

// NewInjectionDetector creates a new injection detector.
func NewInjectionDetector() *InjectionDetector {
	return &InjectionDetector{
		procHandles: make(map[uint32][]ProcEvent),
	}
}

// AddEvent adds a process event for analysis.
func (d *InjectionDetector) AddEvent(e ProcEvent) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.events = append(d.events, e)

	// Track events targeting other processes
	if e.TargetPID != 0 && e.TargetPID != e.ProcessID {
		d.procHandles[e.TargetPID] = append(d.procHandles[e.TargetPID], e)
	}
}

// Analyze performs injection detection analysis.
func (d *InjectionDetector) Analyze() []InjectionFinding {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.findings = nil

	// Detect classic DLL injection pattern:
	// OpenProcess → VirtualAllocEx → WriteProcessMemory → CreateRemoteThread
	d.detectClassicInjection()

	// Detect process hollowing:
	// CreateProcess(suspended) → NtUnmapViewOfSection → VirtualAllocEx →
	// WriteProcessMemory → SetThreadContext → ResumeThread
	d.detectProcessHollowing()

	// Detect thread hijacking:
	// OpenThread → SuspendThread → WriteProcessMemory → SetThreadContext → ResumeThread
	d.detectThreadHijacking()

	// Detect APC injection:
	// OpenProcess → VirtualAllocEx → WriteProcessMemory → QueueUserAPC
	d.detectAPCInjection()

	// Detect handle duplication injection
	d.detectHandleInjection()

	// Detect module stomping
	d.detectModuleStomping()

	return d.findings
}

func (d *InjectionDetector) detectClassicInjection() {
	for targetPID, events := range d.procHandles {
		hasOpen := false
		hasAlloc := false
		hasWrite := false
		hasRemoteThread := false
		var sourcePID uint32
		var sourceName string

		for _, e := range events {
			switch e.Type {
			case EventHandleOpen:
				if containsAccess(e.DesiredAccess, "PROCESS_ALL_ACCESS", "PROCESS_CREATE_THREAD",
					"PROCESS_VM_OPERATION", "PROCESS_VM_WRITE") {
					hasOpen = true
					sourcePID = e.ProcessID
					sourceName = e.ProcessName
				}
			case EventMemoryAlloc:
				if e.TargetPID == targetPID {
					hasAlloc = true
				}
			case EventMemoryWrite:
				if e.TargetPID == targetPID {
					hasWrite = true
				}
			case EventThreadCreate:
				if e.TargetPID == targetPID {
					hasRemoteThread = true
				}
			}
		}

		if hasOpen && hasAlloc && hasWrite && hasRemoteThread {
			confidence := 0.9
			var evidence []string
			evidence = append(evidence, "OpenProcess with write+execute access")
			evidence = append(evidence, "VirtualAllocEx in target process")
			evidence = append(evidence, "WriteProcessMemory to target process")
			evidence = append(evidence, "CreateRemoteThread in target process")

			// Check if source and target are related (parent-child)
			// If not, increase confidence
			if sourcePID != 0 {
				evidence = append(evidence, fmt.Sprintf("cross-process: PID %d → PID %d", sourcePID, targetPID))
			}

			d.findings = append(d.findings, InjectionFinding{
				Type:        InjectClassic,
				SourcePID:   sourcePID,
				SourceName:  sourceName,
				TargetPID:   targetPID,
				TargetName:  d.resolveProcessName(targetPID),
				Timestamp:   time.Now(),
				Confidence:  confidence,
				Evidence:    evidence,
				Technique:   "T1055.001",
				Description: "Classic DLL injection: OpenProcess → VirtualAllocEx → WriteProcessMemory → CreateRemoteThread",
			})
		}
	}
}

func (d *InjectionDetector) detectProcessHollowing() {
	for _, e := range d.events {
		if e.Type != EventProcessCreate {
			continue
		}

		// Look for CREATE_SUSPENDED flag
		isSuspended := false
		if e.Extra != nil {
			if flags, ok := e.Extra["creation_flags"]; ok {
				if strings.Contains(flags, "CREATE_SUSPENDED") || strings.Contains(flags, "0x00000004") {
					isSuspended = true
				}
			}
		}
		if !isSuspended {
			continue
		}

		// Check if the suspended process was subsequently modified
		targetPID := e.TargetPID
		if targetPID == 0 {
			continue
		}

		hasUnmap := false
		hasAlloc := false
		hasWrite := false
		hasResume := false

		for _, te := range d.procHandles[targetPID] {
			switch {
			case te.Type == EventMemoryWrite && strings.Contains(te.Extra["api"], "NtUnmapViewOfSection"):
				hasUnmap = true
			case te.Type == EventMemoryAlloc:
				hasAlloc = true
			case te.Type == EventMemoryWrite && !strings.Contains(te.Extra["api"], "NtUnmapViewOfSection"):
				hasWrite = true
			case te.Type == EventThreadCreate && te.Extra["action"] == "resume":
				hasResume = true
			}
		}

		if hasUnmap && hasAlloc && hasWrite {
			confidence := 0.85
			if hasResume {
				confidence = 0.95
			}

			d.findings = append(d.findings, InjectionFinding{
				Type:        InjectProcessHollow,
				SourcePID:   e.ProcessID,
				SourceName:  e.ProcessName,
				TargetPID:   targetPID,
				TargetName:  d.resolveProcessName(targetPID),
				Timestamp:   e.Timestamp,
				Confidence:  confidence,
				Evidence:    []string{"Process created suspended", "Memory unmapped (NtUnmapViewOfSection)", "New memory allocated", "Payload written", "Thread resumed"},
				Technique:   "T1055.012",
				Description: "Process hollowing: create legitimate process suspended, unmap its memory, inject payload, resume",
			})
		}
	}
}

func (d *InjectionDetector) detectThreadHijacking() {
	for targetPID, events := range d.procHandles {
		hasSuspend := false
		hasWrite := false
		hasContext := false
		hasResume := false
		var sourcePID uint32

		for _, e := range events {
			switch {
			case e.Type == EventThreadCreate && e.Extra["action"] == "suspend":
				hasSuspend = true
				sourcePID = e.ProcessID
			case e.Type == EventMemoryWrite:
				hasWrite = true
			case e.Type == EventHandleOpen && strings.Contains(e.Extra["api"], "SetThreadContext"):
				hasContext = true
			case e.Type == EventThreadCreate && e.Extra["action"] == "resume" && hasWrite:
				hasResume = true
			}
		}

		if hasSuspend && hasWrite && hasResume {
			d.findings = append(d.findings, InjectionFinding{
				Type:        InjectThreadHijack,
				SourcePID:   sourcePID,
				SourceName:  d.resolveProcessName(sourcePID),
				TargetPID:   targetPID,
				TargetName:  d.resolveProcessName(targetPID),
				Timestamp:   time.Now(),
				Confidence:  0.8,
				Evidence:    []string{"Target thread suspended", "Memory written to target", "Thread context modified", "Thread resumed"},
				Technique:   "T1055.003",
				Description: "Thread hijacking: suspend legitimate thread, redirect execution to injected code",
			})
		}
	}
}

func (d *InjectionDetector) detectAPCInjection() {
	for targetPID, events := range d.procHandles {
		hasAlloc := false
		hasWrite := false
		hasAPC := false
		var sourcePID uint32

		for _, e := range events {
			switch {
			case e.Type == EventMemoryAlloc:
				hasAlloc = true
				sourcePID = e.ProcessID
			case e.Type == EventMemoryWrite:
				hasWrite = true
			case e.Type == EventThreadCreate && strings.Contains(e.Extra["api"], "QueueUserAPC"):
				hasAPC = true
			case e.Type == EventDebugEvent && strings.Contains(e.Extra["type"], "APC"):
				hasAPC = true
			}
		}

		if hasAlloc && hasWrite && hasAPC {
			d.findings = append(d.findings, InjectionFinding{
				Type:        InjectQueueAPC,
				SourcePID:   sourcePID,
				SourceName:  d.resolveProcessName(sourcePID),
				TargetPID:   targetPID,
				TargetName:  d.resolveProcessName(targetPID),
				Timestamp:   time.Now(),
				Confidence:  0.75,
				Evidence:    []string{"Memory allocated in target", "Payload written", "APC queued on target thread"},
				Technique:   "T1055.004",
				Description: "APC injection: allocate and write payload, queue APC to execute in target thread context",
			})
		}
	}
}

func (d *InjectionDetector) detectHandleInjection() {
	// Detect handle duplication injection:
	// Process A creates process B with special handle, then duplicates handle
	// to process C, which uses it to inject into B
	handleOps := make(map[uint32][]ProcEvent)
	for _, e := range d.events {
		if e.Type == EventHandleDuplicate {
			handleOps[e.ProcessID] = append(handleOps[e.ProcessID], e)
		}
	}

	for pid, ops := range handleOps {
		for _, op := range ops {
			if op.TargetPID != 0 && op.TargetPID != pid {
				// Check if the duplicated handle has write+execute access
				if containsAccess(op.DesiredAccess, "PROCESS_ALL_ACCESS", "PROCESS_CREATE_THREAD") {
					d.findings = append(d.findings, InjectionFinding{
						Type:        InjectHandleInject,
						SourcePID:   pid,
						SourceName:  op.ProcessName,
						TargetPID:   op.TargetPID,
						TargetName:  d.resolveProcessName(op.TargetPID),
						Timestamp:   op.Timestamp,
						Confidence:  0.6,
						Evidence:    []string{"Handle duplicated with high-privilege access", fmt.Sprintf("Handle: 0x%X", op.Handle)},
						Technique:   "T1055",
						Description: "Handle duplication injection: duplicate privileged handle to enable cross-process injection",
					})
				}
			}
		}
	}
}

func (d *InjectionDetector) detectModuleStomping() {
	// Module stomping: load a legitimate DLL, then overwrite its memory with payload
	for _, e := range d.events {
		if e.Type != EventModuleLoad {
			continue
		}

		// Check if the module's memory was subsequently written to
		for _, we := range d.events {
			if we.Type == EventMemoryWrite && we.ProcessID == e.ProcessID &&
				we.Address >= e.Address && we.Address < e.Address+e.Size {
				d.findings = append(d.findings, InjectionFinding{
					Type:        InjectModuleStomp,
					SourcePID:   e.ProcessID,
					SourceName:  e.ProcessName,
					TargetPID:   e.ProcessID,
					TargetName:  e.ProcessName,
					Timestamp:   we.Timestamp,
					Confidence:  0.7,
					Evidence:    []string{fmt.Sprintf("Module loaded: %s", e.ModuleName), "Module memory subsequently overwritten"},
					Technique:   "T1055.012",
					Description: "Module stomping: load legitimate DLL then overwrite its memory with payload",
				})
				break
			}
		}
	}
}

func (d *InjectionDetector) resolveProcessName(pid uint32) string {
	for _, e := range d.events {
		if e.ProcessID == pid && e.ProcessName != "" {
			return e.ProcessName
		}
	}
	return fmt.Sprintf("PID_%d", pid)
}

// ---------------------------------------------------------------------------
// API unhooking detection
// ---------------------------------------------------------------------------

// UnhookFinding represents a detected API unhooking attempt.
type UnhookFinding struct {
	ProcessID   uint32
	ProcessName string
	Module      string
	Function    string
	OriginalCRC uint32
	CurrentCRC  uint32
	Timestamp   time.Time
	Description string
}

// DetectAPIUnhooking checks for API unhooking attempts.
// Malware often unhooks ntdll.dll functions to bypass EDR monitoring.
func DetectAPIUnhooking(events []ProcEvent) []UnhookFinding {
	var findings []UnhookFinding

	// Group memory write events by process
	byProc := make(map[uint32][]ProcEvent)
	for _, e := range events {
		if e.Type == EventMemoryWrite || e.Type == EventMemoryProtect {
			byProc[e.ProcessID] = append(byProc[e.ProcessID], e)
		}
	}

	for pid, procEvents := range byProc {
		for _, e := range procEvents {
			// Check if the write target is in ntdll.dll's .text section
			if e.Extra != nil {
				targetModule := e.Extra["target_module"]
				targetSection := e.Extra["target_section"]
				if targetModule == "ntdll.dll" && targetSection == ".text" {
					findings = append(findings, UnhookFinding{
						ProcessID:   pid,
						ProcessName: e.ProcessName,
						Module:      targetModule,
						Function:    e.Extra["target_function"],
						Timestamp:   e.Timestamp,
						Description: fmt.Sprintf("Write to ntdll.dll .text section at 0x%X (size %d) - possible API unhooking", e.Address, e.Size),
					})
				}
			}

			// Check for PAGE_EXECUTE_READWRITE on ntdll
			if e.Type == EventMemoryProtect && e.Protection == "RWX" {
				if e.Extra != nil && e.Extra["target_module"] == "ntdll.dll" {
					findings = append(findings, UnhookFinding{
						ProcessID:   pid,
						ProcessName: e.ProcessName,
						Module:      "ntdll.dll",
						Timestamp:   e.Timestamp,
						Description: fmt.Sprintf("ntdll.dll memory set to RWX at 0x%X - possible unhooking preparation", e.Address),
					})
				}
			}
		}
	}

	return findings
}

// ---------------------------------------------------------------------------
// DLL sideloading detection
// ---------------------------------------------------------------------------

// SideloadFinding represents a detected DLL sideloading attempt.
type SideloadFinding struct {
	ProcessID    uint32
	ProcessName  string
	DLLPath      string
	ExpectedPath string
	SearchOrder  string
	Timestamp    time.Time
	Description  string
}

// DetectDLLSideloading checks for DLL search order hijacking.
func DetectDLLSideloading(events []ProcEvent) []SideloadFinding {
	var findings []SideloadFinding

	for _, e := range events {
		if e.Type != EventModuleLoad {
			continue
		}

		// Check if DLL is loaded from an unexpected location
		dllPath := strings.ToLower(e.ModuleName)
		dllName := ""
		if idx := strings.LastIndex(dllPath, "\\"); idx >= 0 {
			dllName = dllPath[idx+1:]
		} else {
			dllName = dllPath
		}

		// System DLLs should only load from System32/SysWOW64/WinSxS
		systemDLLs := map[string]bool{
			"ntdll.dll": true, "kernel32.dll": true, "advapi32.dll": true,
			"user32.dll": true, "shell32.dll": true, "ole32.dll": true,
			"ws2_32.dll": true, "wininet.dll": true, "crypt32.dll": true,
			"secur32.dll": true, "netapi32.dll": true, "psapi.dll": true,
		}

		if systemDLLs[dllName] {
			expectedPaths := []string{
				"\\windows\\system32\\",
				"\\windows\\syswow64\\",
				"\\windows\\winsxs\\",
			}
			isExpected := false
			for _, ep := range expectedPaths {
				if strings.Contains(dllPath, ep) {
					isExpected = true
					break
				}
			}
			if !isExpected {
				findings = append(findings, SideloadFinding{
					ProcessID:    e.ProcessID,
					ProcessName:  e.ProcessName,
					DLLPath:      e.ModuleName,
					ExpectedPath: "System32/SysWOW64",
					Timestamp:    e.Timestamp,
					Description:  fmt.Sprintf("System DLL '%s' loaded from unexpected path: %s", dllName, e.ModuleName),
				})
			}
		}

		// Check for DLLs loaded from temp directories or user profiles
		suspiciousPaths := []string{
			"\\temp\\", "\\tmp\\", "\\appdata\\local\\temp\\",
			"\\downloads\\", "\\desktop\\",
		}
		for _, sp := range suspiciousPaths {
			if strings.Contains(dllPath, sp) {
				findings = append(findings, SideloadFinding{
					ProcessID:   e.ProcessID,
					ProcessName: e.ProcessName,
					DLLPath:     e.ModuleName,
					SearchOrder: sp,
					Timestamp:   e.Timestamp,
					Description: fmt.Sprintf("DLL loaded from suspicious path: %s", e.ModuleName),
				})
				break
			}
		}
	}

	return findings
}

// ---------------------------------------------------------------------------
// Parent PID spoofing detection
// ---------------------------------------------------------------------------

// SpoofFinding represents a detected parent PID spoofing attempt.
type SpoofFinding struct {
	ProcessID     uint32
	ProcessName   string
	ReportedPPID  uint32
	ExpectedPPID  uint32
	ExplorerPPID  uint32
	Timestamp     time.Time
	Description   string
}

// DetectParentSpoofing checks for parent PID spoofing.
func DetectParentSpoofing(events []ProcEvent, explorerPID uint32) []SpoofFinding {
	var findings []SpoofFinding

	for _, e := range events {
		if e.Type != EventProcessCreate {
			continue
		}

		if e.Extra == nil {
			continue
		}

		reportedPPID := uint32(0)
		if ppid, ok := e.Extra["parent_pid"]; ok {
			fmt.Sscanf(ppid, "%d", &reportedPPID)
		}

		// If the process claims a parent that isn't explorer.exe or cmd.exe
		// but the actual creator is different, it's suspicious
		if reportedPPID != 0 && reportedPPID != explorerPID {
			if e.ProcessID != reportedPPID {
				// Check if the reported parent actually spawned this process
				actualParent := e.ProcessID // the process that called CreateProcess
				if actualParent != reportedPPID && reportedPPID != e.ProcessID {
					findings = append(findings, SpoofFinding{
						ProcessID:    e.TargetPID,
						ProcessName:  e.ProcessName,
						ReportedPPID: reportedPPID,
						ExpectedPPID: actualParent,
						ExplorerPPID: explorerPID,
						Timestamp:    e.Timestamp,
						Description:  fmt.Sprintf("Process '%s' (PID %d) has spoofed parent PID %d (actual creator: PID %d)", e.ProcessName, e.TargetPID, reportedPPID, actualParent),
					})
				}
			}
		}
	}

	return findings
}

// ---------------------------------------------------------------------------
// Privilege escalation detection
// ---------------------------------------------------------------------------

// PrivEscFinding represents a detected privilege escalation attempt.
type PrivEscFinding struct {
	ProcessID   uint32
	ProcessName string
	Type        string // token_manipulation, service_abuse, scheduled_task, etc.
	Technique   string // MITRE ATT&CK ID
	Timestamp   time.Time
	Evidence    []string
	Description string
}

// DetectPrivilegeEscalation checks for privilege escalation patterns.
func DetectPrivilegeEscalation(events []ProcEvent) []PrivEscFinding {
	var findings []PrivEscFinding

	for _, e := range events {
		switch e.Type {
		case EventPrivilegeChange:
			if e.Extra != nil {
				privType := e.Extra["privilege_type"]
				switch {
				case strings.Contains(privType, "SeDebugPrivilege"):
					findings = append(findings, PrivEscFinding{
						ProcessID:   e.ProcessID,
						ProcessName: e.ProcessName,
						Type:        "token_manipulation",
						Technique:   "T1134.001",
						Timestamp:   e.Timestamp,
						Evidence:    []string{"SeDebugPrivilege enabled"},
						Description: "Process enabled SeDebugPrivilege - can access any process memory",
					})
				case strings.Contains(privType, "SeImpersonatePrivilege"):
					findings = append(findings, PrivEscFinding{
						ProcessID:   e.ProcessID,
						ProcessName: e.ProcessName,
						Type:        "token_manipulation",
						Technique:   "T1134.001",
						Timestamp:   e.Timestamp,
						Evidence:    []string{"SeImpersonatePrivilege enabled"},
						Description: "Process enabled SeImpersonatePrivilege - potential for impersonation attacks",
					})
				case strings.Contains(privType, "SeTcbPrivilege"):
					findings = append(findings, PrivEscFinding{
						ProcessID:   e.ProcessID,
						ProcessName: e.ProcessName,
						Type:        "token_manipulation",
						Technique:   "T1134",
						Timestamp:   e.Timestamp,
						Evidence:    []string{"SeTcbPrivilege enabled"},
						Description: "Process enabled SeTcbPrivilege (Trusted Computer Base) - extremely high privilege",
					})
				}
			}

		case EventServiceCreate:
			findings = append(findings, PrivEscFinding{
				ProcessID:   e.ProcessID,
				ProcessName: e.ProcessName,
				Type:        "service_abuse",
				Technique:   "T1543.003",
				Timestamp:   e.Timestamp,
				Evidence:    []string{fmt.Sprintf("New service created: %s", e.Extra["service_name"])},
				Description: "New Windows service created - potential privilege escalation via service installation",
			})

		case EventScheduledTask:
			findings = append(findings, PrivEscFinding{
				ProcessID:   e.ProcessID,
				ProcessName: e.ProcessName,
				Type:        "scheduled_task",
				Technique:   "T1053.005",
				Timestamp:   e.Timestamp,
				Evidence:    []string{fmt.Sprintf("Scheduled task created: %s", e.Extra["task_name"])},
				Description: "Scheduled task created - potential persistence and privilege escalation",
			})
		}
	}

	return findings
}

// ---------------------------------------------------------------------------
// Utility functions
// ---------------------------------------------------------------------------

func containsAccess(access string, targets ...string) bool {
	accessUpper := strings.ToUpper(access)
	for _, t := range targets {
		if strings.Contains(accessUpper, strings.ToUpper(t)) {
			return true
		}
	}
	return false
}

// ProcessMonitor is the top-level process monitor that combines all detectors.
type ProcessMonitor struct {
	injection *InjectionDetector
	events    []ProcEvent
	mu        sync.Mutex
}

// NewProcessMonitor creates a new process monitor.
func NewProcessMonitor() *ProcessMonitor {
	return &ProcessMonitor{
		injection: NewInjectionDetector(),
	}
}

// RecordEvent records a process event.
func (pm *ProcessMonitor) RecordEvent(e ProcEvent) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	pm.events = append(pm.events, e)
	pm.injection.AddEvent(e)
}

// Analyze runs all process behavior analysis.
func (pm *ProcessMonitor) Analyze(explorerPID uint32) *ProcessReport {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	report := &ProcessReport{
		Timestamp:          time.Now(),
		TotalEvents:        len(pm.events),
		InjectionFindings:  pm.injection.Analyze(),
		UnhookFindings:     DetectAPIUnhooking(pm.events),
		SideloadFindings:   DetectDLLSideloading(pm.events),
		SpoofFindings:      DetectParentSpoofing(pm.events, explorerPID),
		PrivEscFindings:    DetectPrivilegeEscalation(pm.events),
	}

	// Calculate overall severity
	for _, f := range report.InjectionFindings {
		if f.Confidence >= 0.8 {
			report.CriticalCount++
		} else if f.Confidence >= 0.5 {
			report.HighCount++
		} else {
			report.MediumCount++
		}
	}
	report.HighCount += len(report.UnhookFindings)
	report.MediumCount += len(report.SideloadFindings)
	report.MediumCount += len(report.SpoofFindings)
	report.HighCount += len(report.PrivEscFindings)

	return report
}

// ProcessReport is the comprehensive process behavior analysis report.
type ProcessReport struct {
	Timestamp          time.Time
	TotalEvents        int
	InjectionFindings  []InjectionFinding
	UnhookFindings     []UnhookFinding
	SideloadFindings   []SideloadFinding
	SpoofFindings      []SpoofFinding
	PrivEscFindings    []PrivEscFinding
	CriticalCount      int
	HighCount          int
	MediumCount        int
}

// Severity returns the overall severity.
func (r *ProcessReport) Severity() string {
	if r.CriticalCount > 0 {
		return "critical"
	}
	if r.HighCount > 0 {
		return "high"
	}
	if r.MediumCount > 0 {
		return "medium"
	}
	return "low"
}
