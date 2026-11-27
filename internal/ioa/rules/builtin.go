// Package rules ships EagleSandbox's built-in IOA rule set.
//
// IMPORTANT (compliance note): every rule below was authored independently for
// EagleSandbox. The detections are modelled on publicly documented adversary
// behaviors and the MITRE ATT&CK technique taxonomy (a public knowledge base).
// No detection logic, regular expressions, thresholds, or wording were copied
// from any third-party sandbox, threat-intelligence feed, or vendor product.
package rules

import "github.com/eaglesandbox/eaglesandbox/internal/ioa"

// BuiltinRules returns the default, original detection rule set.
func BuiltinRules() []ioa.Rule {
	return []ioa.Rule{
		{
			ID:          "EAGLE-0001",
			Name:        "Encoded PowerShell command line",
			Tactic:      "Execution",
			Technique:   "T1059.003",
			Severity:    "high",
			Description: "A process launched PowerShell with an encoded (-enc/-encodedcommand) payload, a common way to hide malicious script content.",
			Match: ioa.Matcher{
				Category: ioa.Category("process"),
				Field:    "target",
				Op:       "contains",
				Values:   []string{"powershell", "-enc"},
				Mode:     "all",
			},
		},
		{
			ID:          "EAGLE-0002",
			Name:        "Classic remote-thread process injection",
			Tactic:      "Defense Evasion",
			Technique:   "T1055.001",
			Severity:    "critical",
			Description: "Allocation of memory in a foreign process, a write into that memory, followed by a remote thread creation — the canonical code-injection pattern.",
			Match: ioa.Matcher{
				Category: ioa.Category("memory"),
				API:      "VirtualAllocEx",
				Action:   "alloc",
			},
			Sequence: &ioa.Sequence{
				Steps: []ioa.Matcher{
					{Category: ioa.Category("memory"), API: "WriteProcessMemory", Action: "writemem"},
					{Category: ioa.Category("thread"), API: "CreateRemoteThread", Action: "createremotethread"},
				},
				WindowMs: 5000,
			},
		},
		{
			ID:          "EAGLE-0003",
			Name:        "Run-key registry persistence",
			Tactic:      "Persistence",
			Technique:   "T1547.001",
			Severity:    "high",
			Description: "A value was written under an auto-run registry location (Run / RunOnce / RunServices), causing execution at logon.",
			Match: ioa.Matcher{
				Category: ioa.Category("registry"),
				Action:   "setvalue",
				Field:    "target",
				Op:       "contains",
				Values:   []string{"\\Run", "RunOnce", "RunServices"},
				Mode:     "any",
			},
		},
		{
			ID:          "EAGLE-0004",
			Name:        "Scheduled-task creation",
			Tactic:      "Persistence",
			Technique:   "T1053.005",
			Severity:    "high",
			Description: "schtasks.exe was used with /create, a frequent persistence and execution mechanism.",
			Match: ioa.Matcher{
				Category: ioa.Category("process"),
				Field:    "target",
				Op:       "contains",
				Values:   []string{"schtasks", "/create"},
				Mode:     "all",
			},
		},
		{
			ID:          "EAGLE-0005",
			Name:        "Windows service creation",
			Tactic:      "Persistence",
			Technique:   "T1543.003",
			Severity:    "high",
			Description: "A new service was registered, a common way to achieve durable execution with SYSTEM privileges.",
			Match: ioa.Matcher{
				Category: ioa.Category("service"),
				Action:   "create",
			},
		},
		{
			ID:          "EAGLE-0006",
			Name:        "Volume shadow copy deletion",
			Tactic:      "Impact",
			Technique:   "T1490",
			Severity:    "critical",
			Description: "vssadmin was used to delete shadow copies, a hallmark of ransomware attempting to block recovery.",
			Match: ioa.Matcher{
				Category: ioa.Category("process"),
				Field:    "target",
				Op:       "contains",
				Values:   []string{"vssadmin", "delete", "shadows"},
				Mode:     "all",
			},
		},
		{
			ID:          "EAGLE-0007",
			Name:        "Mass file write activity",
			Tactic:      "Impact",
			Technique:   "T1486",
			Severity:    "high",
			Description: "More than 50 file-write operations occurred in a short window, consistent with bulk encryption or wiping.",
			Match: ioa.Matcher{
				Category: ioa.Category("file"),
				Action:   "write",
			},
			Threshold: &ioa.Threshold{Count: 50, WithinMs: 15000},
		},
		{
			ID:          "EAGLE-0008",
			Name:        "LSASS process access",
			Tactic:      "Credential Access",
			Technique:   "T1003.001",
			Severity:    "critical",
			Description: "A process opened the LSASS memory space, typical of credential-theft tooling.",
			Match: ioa.Matcher{
				Category: ioa.Category("process"),
				Action:   "open",
				Field:    "detail",
				Op:       "contains",
				Value:    "lsass",
			},
		},
		{
			ID:          "EAGLE-0009",
			Name:        "Self-deletion via cmd",
			Tactic:      "Defense Evasion",
			Technique:   "T1027",
			Severity:    "medium",
			Description: "A command interpreter was launched with /c del, often used by malware to remove its own dropped copy.",
			Match: ioa.Matcher{
				Category: ioa.Category("process"),
				Field:    "target",
				Op:       "contains",
				Values:   []string{"cmd", "/c", "del"},
				Mode:     "all",
			},
		},
		{
			ID:          "EAGLE-0010",
			Name:        "Possible C2 beaconing",
			Tactic:      "Command and Control",
			Technique:   "T1071",
			Severity:    "medium",
			Description: "Ten or more outbound network requests within 30 seconds, a pattern consistent with command-and-control check-ins.",
			Match: ioa.Matcher{
				Category: ioa.Category("network"),
				Action:   "request",
			},
			Threshold: &ioa.Threshold{Count: 10, WithinMs: 30000},
		},
		{
			ID:          "EAGLE-0011",
			Name:        "WMI method execution",
			Tactic:      "Execution",
			Technique:   "T1047",
			Severity:    "medium",
			Description: "A WMI method or query was executed, a living-off-the-land execution vector.",
			Match: ioa.Matcher{
				Category: ioa.Category("wmi"),
				Action:   "exec",
			},
		},
		{
			ID:          "EAGLE-0012",
			Name:        "Process hollowing (suspended + inject + resume)",
			Tactic:      "Defense Evasion",
			Technique:   "T1055.012",
			Severity:    "critical",
			Description: "A process was created in a suspended state, its memory was overwritten, and execution was resumed — the process-hollowing pattern.",
			Match: ioa.Matcher{
				Category: ioa.Category("process"),
				Action:   "create",
				Field:    "detail",
				Op:       "contains",
				Value:    "suspended",
			},
			Sequence: &ioa.Sequence{
				Steps: []ioa.Matcher{
					{Category: ioa.Category("memory"), API: "WriteProcessMemory", Action: "writemem"},
					{Category: ioa.Category("thread"), Action: "resume"},
				},
				WindowMs: 6000,
			},
		},
		{
			ID:          "EAGLE-0013",
			Name:        "Mshta / scripting host launch",
			Tactic:      "Defense Evasion",
			Technique:   "T1170",
			Severity:    "medium",
			Description: "mshta.exe was launched, frequently abused to run scripted payloads without a browser.",
			Match: ioa.Matcher{
				Category: ioa.Category("process"),
				Field:    "target",
				Op:       "contains",
				Value:    "mshta",
			},
		},
		{
			ID:          "EAGLE-0014",
			Name:        "Rundll32 / Regsvr32 abuse",
			Tactic:      "Defense Evasion",
			Technique:   "T1218",
			Severity:    "medium",
			Description: "rundll32 or regsvr32 was launched, common LOLOBins for proxying malicious code execution.",
			Match: ioa.Matcher{
				Category: ioa.Category("process"),
				Field:    "target",
				Op:       "contains",
				Values:   []string{"rundll32", "regsvr32"},
				Mode:     "any",
			},
		},
		{
			ID:          "EAGLE-0015",
			Name:        "Sandbox / VM fingerprinting",
			Tactic:      "Discovery",
			Technique:   "T1497.001",
			Severity:    "low",
			Description: "A process queried system firmware or hardware identifiers, a typical sandbox-evasion probe.",
			Match: ioa.Matcher{
				Category: ioa.Category("process"),
				Field:    "target",
				Op:       "contains",
				Values:   []string{"csproduct", "wmic", "bios"},
				Mode:     "any",
			},
		},
		{
			ID:          "EAGLE-0016",
			Name:        "Remote file download (URLDownloadToFile)",
			Tactic:      "Command and Control",
			Technique:   "T1105",
			Severity:    "medium",
			Description: "A binary fetched a remote payload via URLDownloadToFile, used for second-stage delivery.",
			Match: ioa.Matcher{
				Category: ioa.Category("network"),
				API:      "URLDownloadToFileW",
			},
		},
		{
			ID:          "EAGLE-0017",
			Name:        "Registry value modification",
			Tactic:      "Defense Evasion",
			Technique:   "T1112",
			Severity:    "low",
			Description: "A registry value was modified; aggregated as a lower-severity configuration-tampering signal.",
			Match: ioa.Matcher{
				Category: ioa.Category("registry"),
				Action:   "setvalue",
			},
		},
	}
}
