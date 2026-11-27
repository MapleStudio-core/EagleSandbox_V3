// Package persistence detects persistence mechanisms established by malware.
//
// It monitors registry autorun keys, scheduled tasks, service creation,
// startup folder modifications, WMI event subscriptions, COM hijacking,
// and other Windows persistence techniques (MITRE ATT&CK TA0003).
//
// SECURITY: This module is for DEFENSIVE analysis only.
package persistence

import (
	"fmt"
	"strings"
	"time"
)

// PersistenceType classifies the persistence mechanism.
type PersistenceType string

const (
	PersistRegistryAutorun  PersistenceType = "registry_autorun"
	PersistRegistryAppInit  PersistenceType = "registry_appinit"
	PersistRegistryWinlogon PersistenceType = "registry_winlogon"
	PersistService          PersistenceType = "windows_service"
	PersistScheduledTask    PersistenceType = "scheduled_task"
	PersistStartupFolder    PersistenceType = "startup_folder"
	PersistWMISubscription  PersistenceType = "wmi_event_subscription"
	PersistCOMHijack        PersistenceType = "com_hijacking"
	PersistIFEO             PersistenceType = "image_file_execution_options"
	PersistBrowserExtension PersistenceType = "browser_extension"
	PersistDLLSearchOrder   PersistenceType = "dll_search_order"
	PersistShortcutMod      PersistenceType = "shortcut_modification"
	PersistBitsJob          PersistenceType = "bits_job"
	PersistTimeProvider     PersistenceType = "time_provider_dll"
	PersistPrintProcessor   PersistenceType = "print_processor"
	PersistLSASecurity      PersistenceType = "lsa_security_package"
	PersistShellExtension   PersistenceType = "shell_extension"
	PersistWinsockLSP       PersistenceType = "winsock_lsp"
	PersistNetsh            PersistenceType = "netsh_helper"
	PersistSecuritySupport  PersistenceType = "security_support_provider"
)

// PersistenceFinding represents a detected persistence mechanism.
type PersistenceFinding struct {
	Type        PersistenceType
	Technique   string // MITRE ATT&CK technique ID
	ProcessID   uint32
	ProcessName string
	Target      string // registry path, service name, file path, etc.
	Value       string // the value/command being set
	Timestamp   time.Time
	Confidence  float64
	Description string
}

// RegistryEvent represents a registry modification event.
type RegistryEvent struct {
	Operation   string // set, delete, create_key
	Path        string
	ValueName   string
	ValueData   string
	ValueType   string // REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ, REG_DWORD
	ProcessID   uint32
	ProcessName string
	Timestamp   time.Time
}

// FileEvent represents a file system event.
type FileEvent struct {
	Operation   string // create, modify, delete, rename
	Path        string
	Content     string // first 256 bytes or hash
	ProcessID   uint32
	ProcessName string
	Timestamp   time.Time
}

// ServiceEvent represents a service management event.
type ServiceEvent struct {
	Operation    string // create, modify, start, stop, delete
	ServiceName  string
	DisplayName  string
	BinaryPath   string
	StartType    string // auto, manual, disabled
	ProcessID    uint32
	ProcessName  string
	Timestamp    time.Time
}

// TaskEvent represents a scheduled task event.
type TaskEvent struct {
	Operation  string // create, modify, delete
	TaskName   string
	Command    string
	Trigger    string // on_logon, on_start, on_schedule, etc.
	RunAs      string
	ProcessID  uint32
	ProcessName string
	Timestamp  time.Time
}

// AutorunLocations defines the registry paths commonly used for persistence.
var AutorunLocations = []struct {
	Path      string
	Type      PersistenceType
	Technique string
	Severity  string
}{
	// Run keys
	{`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, PersistRegistryAutorun, "T1547.001", "high"},
	{`HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, PersistRegistryAutorun, "T1547.001", "high"},
	{`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`, PersistRegistryAutorun, "T1547.001", "medium"},
	{`HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`, PersistRegistryAutorun, "T1547.001", "medium"},
	{`HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`, PersistRegistryAutorun, "T1547.001", "high"},

	// Winlogon keys
	{`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit`, PersistRegistryWinlogon, "T1547.004", "critical"},
	{`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell`, PersistRegistryWinlogon, "T1547.004", "critical"},
	{`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify`, PersistRegistryWinlogon, "T1547.004", "critical"},

	// AppInit_DLLs
	{`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs`, PersistRegistryAppInit, "T1546.010", "high"},

	// Image File Execution Options
	{`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`, PersistIFEO, "T1546.012", "high"},

	// SilentProcessExit
	{`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit`, PersistIFEO, "T1546.012", "high"},

	// Shell extensions
	{`HKLM\SOFTWARE\Classes\Directory\ShellEx\ContextMenuHandlers`, PersistShellExtension, "T1546.015", "medium"},
	{`HKLM\SOFTWARE\Classes\*\ShellEx\ContextMenuHandlers`, PersistShellExtension, "T1546.015", "medium"},

	// Security providers
	{`HKLM\SYSTEM\CurrentControlSet\Services\Lsa\`, PersistLSASecurity, "T1547.008", "critical"},
	{`HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Authentication Packages`, PersistLSASecurity, "T1547.008", "critical"},
	{`HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Security Packages`, PersistLSASecurity, "T1547.008", "critical"},

	// Time providers
	{`HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders`, PersistTimeProvider, "T1547.003", "high"},

	// Print processors
	{`HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors`, PersistPrintProcessor, "T1547.010", "high"},
	{`HKLM\SYSTEM\CurrentControlSet\Control\Print\Environments\Windows x64\Print Processors`, PersistPrintProcessor, "T1547.010", "high"},

	// Winsock LSP
	{`HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\Protocol_catalog9\Catalog_Entries`, PersistWinsockLSP, "T1547.010", "high"},
	{`HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\Protocol_catalog9\Catalog_Entries64`, PersistWinsockLSP, "T1547.010", "high"},

	// Netsh helpers
	{`HKLM\SOFTWARE\Microsoft\NetSh`, PersistNetsh, "T1546.007", "medium"},

	// Browser extensions
	{`HKLM\SOFTWARE\Google\Chrome\Extensions`, PersistBrowserExtension, "T1176", "medium"},
	{`HKCU\SOFTWARE\Google\Chrome\Extensions`, PersistBrowserExtension, "T1176", "medium"},
	{`HKLM\SOFTWARE\Mozilla\Firefox\Extensions`, PersistBrowserExtension, "T1176", "medium"},

	// COM hijacking
	{`HKLM\SOFTWARE\Classes\CLSID`, PersistCOMHijack, "T1546.015", "high"},
	{`HKCU\SOFTWARE\Classes\CLSID`, PersistCOMHijack, "T1546.015", "high"},
	{`HKCR\CLSID`, PersistCOMHijack, "T1546.015", "high"},

	// Security Support Provider
	{`HKLM\SYSTEM\CurrentControlSet\Control\Lsa\OSConfig\Security Packages`, PersistSecuritySupport, "T1547.008", "critical"},
}

// StartupFolderPaths defines the startup folder locations.
var StartupFolderPaths = []string{
	`C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\`,
	`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\`,
	`C:\Documents and Settings\All Users\Start Menu\Programs\Startup\`,
}

// DetectRegistryPersistence analyzes registry events for persistence.
func DetectRegistryPersistence(events []RegistryEvent) []PersistenceFinding {
	var findings []PersistenceFinding

	for _, e := range events {
		if e.Operation != "set" && e.Operation != "create_key" {
			continue
		}

		pathLower := strings.ToLower(e.Path)

		for _, loc := range AutorunLocations {
			locLower := strings.ToLower(loc.Path)
			if strings.HasPrefix(pathLower, strings.ToLower(locLower)) {
				confidence := 0.7
				if loc.Severity == "critical" {
					confidence = 0.9
				}

				findings = append(findings, PersistenceFinding{
					Type:        loc.Type,
					Technique:   loc.Technique,
					ProcessID:   e.ProcessID,
					ProcessName: e.ProcessName,
					Target:      e.Path + `\` + e.ValueName,
					Value:       e.ValueData,
					Timestamp:   e.Timestamp,
					Confidence:  confidence,
					Description: fmt.Sprintf("Registry persistence: %s modified by %s (PID %d)", e.Path, e.ProcessName, e.ProcessID),
				})
				break
			}
		}
	}

	return findings
}

// DetectStartupFolderPersistence analyzes file events for startup folder persistence.
func DetectStartupFolderPersistence(events []FileEvent) []PersistenceFinding {
	var findings []PersistenceFinding

	for _, e := range events {
		if e.Operation != "create" && e.Operation != "modify" {
			continue
		}

		pathLower := strings.ToLower(e.Path)
		for _, sf := range StartupFolderPaths {
			sfLower := strings.ToLower(sf)
			if matchWildcard(pathLower, sfLower) {
				findings = append(findings, PersistenceFinding{
					Type:        PersistStartupFolder,
					Technique:   "T1547.001",
					ProcessID:   e.ProcessID,
					ProcessName: e.ProcessName,
					Target:      e.Path,
					Value:       e.Content,
					Timestamp:   e.Timestamp,
					Confidence:  0.8,
					Description: fmt.Sprintf("File created in startup folder: %s", e.Path),
				})
				break
			}
		}
	}

	return findings
}

// DetectServicePersistence analyzes service events for persistence.
func DetectServicePersistence(events []ServiceEvent) []PersistenceFinding {
	var findings []PersistenceFinding

	for _, e := range events {
		if e.Operation != "create" {
			continue
		}

		confidence := 0.6
		// Higher confidence if service is set to auto-start
		if strings.EqualFold(e.StartType, "auto") || e.StartType == "2" {
			confidence = 0.8
		}

		findings = append(findings, PersistenceFinding{
			Type:        PersistService,
			Technique:   "T1543.003",
			ProcessID:   e.ProcessID,
			ProcessName: e.ProcessName,
			Target:      e.ServiceName,
			Value:       e.BinaryPath,
			Timestamp:   e.Timestamp,
			Confidence:  confidence,
			Description: fmt.Sprintf("New service created: %s (%s) - binary: %s, start: %s",
				e.ServiceName, e.DisplayName, e.BinaryPath, e.StartType),
		})
	}

	return findings
}

// DetectScheduledTaskPersistence analyzes task events for persistence.
func DetectScheduledTaskPersistence(events []TaskEvent) []PersistenceFinding {
	var findings []PersistenceFinding

	for _, e := range events {
		if e.Operation != "create" {
			continue
		}

		confidence := 0.7
		// Higher confidence for system-level triggers
		if e.Trigger == "on_start" || e.Trigger == "on_logon" {
			confidence = 0.85
		}

		findings = append(findings, PersistenceFinding{
			Type:        PersistScheduledTask,
			Technique:   "T1053.005",
			ProcessID:   e.ProcessID,
			ProcessName: e.ProcessName,
			Target:      e.TaskName,
			Value:       e.Command,
			Timestamp:   e.Timestamp,
			Confidence:  confidence,
			Description: fmt.Sprintf("Scheduled task created: %s - command: %s, trigger: %s, runas: %s",
				e.TaskName, e.Command, e.Trigger, e.RunAs),
		})
	}

	return findings
}

// DetectBITSJobPersistence checks for BITS job persistence.
func DetectBITSJobPersistence(events []RegistryEvent, fileEvents []FileEvent) []PersistenceFinding {
	var findings []PersistenceFinding

	// BITS jobs are stored in specific registry locations
	bitsPaths := []string{
		`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\BITS`,
		`qmgr.db`, // BITS database file
		`qmgr.dat`,
	}

	for _, e := range fileEvents {
		pathLower := strings.ToLower(e.Path)
		for _, bp := range bitsPaths {
			if strings.Contains(pathLower, strings.ToLower(bp)) {
				findings = append(findings, PersistenceFinding{
					Type:        PersistBitsJob,
					Technique:   "T1197",
					ProcessID:   e.ProcessID,
					ProcessName: e.ProcessName,
					Target:      e.Path,
					Timestamp:   e.Timestamp,
					Confidence:  0.7,
					Description: "BITS job database modified - potential BITS persistence",
				})
				break
			}
		}
	}

	return findings
}

// DetectWMIPersistence checks for WMI event subscription persistence.
func DetectWMIPersistence(events []RegistryEvent) []PersistenceFinding {
	var findings []PersistenceFinding

	wmiPaths := []string{
		`root\subscription`,
		`__eventfilter`,
		`__eventconsumer`,
		`__filtertoconsumerbinding`,
		`commandlineeventconsumer`,
		`activeeventconsumer`,
	}

	for _, e := range events {
		pathLower := strings.ToLower(e.Path)
		for _, wp := range wmiPaths {
			if strings.Contains(pathLower, strings.ToLower(wp)) {
				findings = append(findings, PersistenceFinding{
					Type:        PersistWMISubscription,
					Technique:   "T1546.003",
					ProcessID:   e.ProcessID,
					ProcessName: e.ProcessName,
					Target:      e.Path,
					Value:       e.ValueData,
					Timestamp:   e.Timestamp,
					Confidence:  0.85,
					Description: "WMI event subscription created - WMI persistence mechanism",
				})
				break
			}
		}
	}

	return findings
}

// DetectCOMHijacking checks for COM object hijacking.
func DetectCOMHijacking(events []RegistryEvent) []PersistenceFinding {
	var findings []PersistenceFinding

	for _, e := range events {
		if e.Operation != "set" {
			continue
		}

		pathLower := strings.ToLower(e.Path)
		// Check for InprocServer32 or LocalServer32 modifications
		if (strings.Contains(pathLower, `clsid`) &&
			(strings.Contains(pathLower, `inprocserver32`) ||
				strings.Contains(pathLower, `localserver32`))) {

			// Check if the value is a DLL path
			if e.ValueName == "" || strings.EqualFold(e.ValueName, "(default)") {
				if strings.HasSuffix(strings.ToLower(e.ValueData), ".dll") {
					findings = append(findings, PersistenceFinding{
						Type:        PersistCOMHijack,
						Technique:   "T1546.015",
						ProcessID:   e.ProcessID,
						ProcessName: e.ProcessName,
						Target:      e.Path,
						Value:       e.ValueData,
						Timestamp:   e.Timestamp,
						Confidence:  0.75,
						Description: fmt.Sprintf("COM object hijacking: %s → %s", e.Path, e.ValueData),
					})
				}
			}
		}
	}

	return findings
}

// DetectIFEO checks for Image File Execution Options persistence.
func DetectIFEO(events []RegistryEvent) []PersistenceFinding {
	var findings []PersistenceFinding

	for _, e := range events {
		if e.Operation != "set" {
			continue
		}

		pathLower := strings.ToLower(e.Path)
		if strings.Contains(pathLower, `image file execution options`) {
			// Debugger value is the most common IFEO persistence
			if strings.EqualFold(e.ValueName, "debugger") {
				findings = append(findings, PersistenceFinding{
					Type:        PersistIFEO,
					Technique:   "T1546.012",
					ProcessID:   e.ProcessID,
					ProcessName: e.ProcessName,
					Target:      e.Path + `\` + e.ValueName,
					Value:       e.ValueData,
					Timestamp:   e.Timestamp,
					Confidence:  0.9,
					Description: fmt.Sprintf("IFEO debugger set: %s → %s", e.Path, e.ValueData),
				})
			}

			// GlobalFlag value
			if strings.EqualFold(e.ValueName, "globalflag") {
				findings = append(findings, PersistenceFinding{
					Type:        PersistIFEO,
					Technique:   "T1546.012",
					ProcessID:   e.ProcessID,
					ProcessName: e.ProcessName,
					Target:      e.Path + `\` + e.ValueName,
					Value:       e.ValueData,
					Timestamp:   e.Timestamp,
					Confidence:  0.7,
					Description: fmt.Sprintf("IFEO GlobalFlag modified: %s → %s", e.Path, e.ValueData),
				})
			}
		}
	}

	return findings
}

// ---------------------------------------------------------------------------
// Comprehensive persistence analysis
// ---------------------------------------------------------------------------

// PersistenceReport is the comprehensive persistence analysis report.
type PersistenceReport struct {
	Timestamp     time.Time
	Findings      []PersistenceFinding
	CriticalCount int
	HighCount     int
	MediumCount   int
	LowCount      int
}

// Severity returns the overall severity.
func (r *PersistenceReport) Severity() string {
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

// AnalyzePersistence performs comprehensive persistence analysis.
func AnalyzePersistence(regEvents []RegistryEvent, fileEvents []FileEvent,
	svcEvents []ServiceEvent, taskEvents []TaskEvent) *PersistenceReport {

	report := &PersistenceReport{
		Timestamp: time.Now(),
	}

	// Run all detectors
	report.Findings = append(report.Findings, DetectRegistryPersistence(regEvents)...)
	report.Findings = append(report.Findings, DetectStartupFolderPersistence(fileEvents)...)
	report.Findings = append(report.Findings, DetectServicePersistence(svcEvents)...)
	report.Findings = append(report.Findings, DetectScheduledTaskPersistence(taskEvents)...)
	report.Findings = append(report.Findings, DetectBITSJobPersistence(regEvents, fileEvents)...)
	report.Findings = append(report.Findings, DetectWMIPersistence(regEvents)...)
	report.Findings = append(report.Findings, DetectCOMHijacking(regEvents)...)
	report.Findings = append(report.Findings, DetectIFEO(regEvents)...)

	// Count severities
	for _, f := range report.Findings {
		switch {
		case f.Technique == "T1547.004" || f.Technique == "T1547.008": // Winlogon, LSA
			report.CriticalCount++
		case f.Confidence >= 0.8:
			report.HighCount++
		case f.Confidence >= 0.5:
			report.MediumCount++
		default:
			report.LowCount++
		}
	}

	return report
}

// ---------------------------------------------------------------------------
// Utility functions
// ---------------------------------------------------------------------------

// matchWildcard performs simple wildcard matching (supports * only).
func matchWildcard(s, pattern string) bool {
	if pattern == "" {
		return s == ""
	}
	if pattern == "*" {
		return true
	}

	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return s == pattern
	}

	// Check prefix
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]

	// Check each subsequent part
	for i := 1; i < len(parts); i++ {
		part := parts[i]
		if part == "" {
			continue
		}
		idx := strings.Index(s, part)
		if idx < 0 {
			return false
		}
		s = s[idx+len(part):]
	}

	// If pattern doesn't end with *, the suffix must match
	if !strings.HasSuffix(pattern, "*") {
		return strings.HasSuffix(s, "")
	}

	return true
}
