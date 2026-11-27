// Package mitre provides MITRE ATT&CK framework mapping for EagleSandbox.
//
// It maps detected behaviors to MITRE ATT&CK techniques, tactics, and
// provides coverage analysis and detection gap identification.
package mitre

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// MITRE ATT&CK types
// ---------------------------------------------------------------------------

// Tactic represents a MITRE ATT&CK tactic.
type Tactic string

const (
	TacticReconnaissance     Tactic = "reconnaissance"
	TacticResourceDev        Tactic = "resource-development"
	TacticInitialAccess      Tactic = "initial-access"
	TacticExecution          Tactic = "execution"
	TacticPersistence        Tactic = "persistence"
	TacticPrivilegeEscalation Tactic = "privilege-escalation"
	TacticDefenseEvasion     Tactic = "defense-evasion"
	TacticCredentialAccess   Tactic = "credential-access"
	TacticDiscovery          Tactic = "discovery"
	TacticLateralMovement    Tactic = "lateral-movement"
	TacticCollection         Tactic = "collection"
	TacticC2                 Tactic = "command-and-control"
	TacticExfiltration       Tactic = "exfiltration"
	TacticImpact             Tactic = "impact"
)

// AllTactics returns all ATT&CK tactics in order.
func AllTactics() []Tactic {
	return []Tactic{
		TacticReconnaissance,
		TacticResourceDev,
		TacticInitialAccess,
		TacticExecution,
		TacticPersistence,
		TacticPrivilegeEscalation,
		TacticDefenseEvasion,
		TacticCredentialAccess,
		TacticDiscovery,
		TacticLateralMovement,
		TacticCollection,
		TacticC2,
		TacticImpact,
	}
}

// TacticName returns the display name for a tactic.
func TacticName(t Tactic) string {
	names := map[Tactic]string{
		TacticReconnaissance:      "Reconnaissance",
		TacticResourceDev:         "Resource Development",
		TacticInitialAccess:       "Initial Access",
		TacticExecution:           "Execution",
		TacticPersistence:         "Persistence",
		TacticPrivilegeEscalation: "Privilege Escalation",
		TacticDefenseEvasion:      "Defense Evasion",
		TacticCredentialAccess:    "Credential Access",
		TacticDiscovery:           "Discovery",
		TacticLateralMovement:     "Lateral Movement",
		TacticCollection:          "Collection",
		TacticC2:                  "Command and Control",
		TacticExfiltration:        "Exfiltration",
		TacticImpact:              "Impact",
	}
	if name, ok := names[t]; ok {
		return name
	}
	return string(t)
}

// Technique represents a MITRE ATT&CK technique.
type Technique struct {
	ID          string   `json:"id"`           // e.g., "T1055"
	Name        string   `json:"name"`         // e.g., "Process Injection"
	Tactic      Tactic   `json:"tactic"`       // Primary tactic
	SubTactics  []Tactic `json:"sub_tactics"`  // Additional tactics
	Platform    []string `json:"platform"`     // e.g., ["Windows", "Linux"]
	Description string   `json:"description"`
	Detection   string   `json:"detection"`
	URL         string   `json:"url"`
}

// SubTechnique represents a MITRE ATT&CK sub-technique.
type SubTechnique struct {
	ID          string    `json:"id"`          // e.g., "T1055.001"
	ParentID    string    `json:"parent_id"`   // e.g., "T1055"
	Name        string    `json:"name"`        // e.g., "DLL Injection"
	Tactic      Tactic    `json:"tactic"`
	Description string    `json:"description"`
	Detection   string    `json:"detection"`
}

// TechniqueMapping maps a sandbox detection to a MITRE technique.
type TechniqueMapping struct {
	TechniqueID  string   `json:"technique_id"`
	Confidence   float64  `json:"confidence"`
	Evidence     []string `json:"evidence"`
	DetectionRule string  `json:"detection_rule"`
	Timestamp    time.Time `json:"timestamp"`
	Process      string   `json:"process"`
}

// CoverageReport contains ATT&CK coverage analysis.
type CoverageReport struct {
	TotalTechniques    int                `json:"total_techniques"`
	DetectedTechniques int                `json:"detected_techniques"`
	CoveragePercent    float64            `json:"coverage_percent"`
	TacticCoverage     map[string]int     `json:"tactic_coverage"`
	Techniques         []TechniqueMapping `json:"techniques"`
	Gaps               []string           `json:"gaps"`
	GeneratedAt        time.Time          `json:"generated_at"`
}

// ---------------------------------------------------------------------------
// Technique database
// ---------------------------------------------------------------------------

// Database contains the MITRE ATT&CK technique database.
type Database struct {
	techniques    map[string]*Technique
	subTechniques map[string]*SubTechnique
	mappings      map[string][]string // detection rule -> technique IDs
	mu            sync.RWMutex
}

// NewDatabase creates a new MITRE ATT&CK database.
func NewDatabase() *Database {
	db := &Database{
		techniques:    make(map[string]*Technique),
		subTechniques: make(map[string]*SubTechnique),
		mappings:      make(map[string][]string),
	}

	// Load built-in techniques
	db.loadBuiltinTechniques()
	db.loadBuiltinMappings()

	return db
}

// GetTechnique returns a technique by ID.
func (db *Database) GetTechnique(id string) *Technique {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return db.techniques[id]
}

// GetSubTechnique returns a sub-technique by ID.
func (db *Database) GetSubTechnique(id string) *SubTechnique {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return db.subTechniques[id]
}

// GetTechniquesByTactic returns all techniques for a tactic.
func (db *Database) GetTechniquesByTactic(tactic Tactic) []*Technique {
	db.mu.RLock()
	defer db.mu.RUnlock()

	var result []*Technique
	for _, t := range db.techniques {
		if t.Tactic == tactic {
			result = append(result, t)
		}
	}
	return result
}

// MapDetection maps a detection rule to MITRE techniques.
func (db *Database) MapDetection(ruleID string) []string {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return db.mappings[ruleID]
}

// AnalyzeCoverage generates a coverage report.
func (db *Database) AnalyzeCoverage(mappings []TechniqueMapping) *CoverageReport {
	report := &CoverageReport{
		TotalTechniques: len(db.techniques),
		TacticCoverage:  make(map[string]int),
		GeneratedAt:     time.Now(),
	}

	seen := make(map[string]bool)
	tacticSeen := make(map[Tactic]bool)

	for _, m := range mappings {
		if seen[m.TechniqueID] {
			continue
		}
		seen[m.TechniqueID] = true

		tech := db.GetTechnique(m.TechniqueID)
		if tech == nil {
			continue
		}

		report.DetectedTechniques++
		report.Techniques = append(report.Techniques, m)

		tacticSeen[tech.Tactic] = true
		report.TacticCoverage[string(tech.Tactic)]++
	}

	if report.TotalTechniques > 0 {
		report.CoveragePercent = float64(report.DetectedTechniques) / float64(report.TotalTechniques) * 100
	}

	// Identify gaps
	for tactic := range AllTactics() {
		if !tacticSeen[tactic] {
			report.Gaps = append(report.Gaps, fmt.Sprintf("No detections for tactic: %s", TacticName(tactic)))
		}
	}

	// Sort techniques by confidence
	sort.Slice(report.Techniques, func(i, j int) bool {
		return report.Techniques[i].Confidence > report.Techniques[j].Confidence
	})

	return report
}

// LoadFromFile loads techniques from a JSON file.
func (db *Database) LoadFromFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read file: %w", err)
	}

	var techniques []*Technique
	if err := json.Unmarshal(data, &techniques); err != nil {
		return fmt.Errorf("failed to parse file: %w", err)
	}

	db.mu.Lock()
	defer db.mu.Unlock()

	for _, t := range techniques {
		db.techniques[t.ID] = t
	}

	return nil
}

// ---------------------------------------------------------------------------
// Built-in technique database
// ---------------------------------------------------------------------------

func (db *Database) loadBuiltinTechniques() {
	techniques := []*Technique{
		// Initial Access
		{ID: "T1566", Name: "Phishing", Tactic: TacticInitialAccess, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1190", Name: "Exploit Public-Facing Application", Tactic: TacticInitialAccess, Platform: []string{"Windows", "Linux"}},
		{ID: "T1203", Name: "Exploitation for Client Execution", Tactic: TacticInitialAccess, Platform: []string{"Windows"}},

		// Execution
		{ID: "T1059", Name: "Command and Scripting Interpreter", Tactic: TacticExecution, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1059.001", Name: "PowerShell", Tactic: TacticExecution, Platform: []string{"Windows"}},
		{ID: "T1059.003", Name: "Windows Command Shell", Tactic: TacticExecution, Platform: []string{"Windows"}},
		{ID: "T1059.005", Name: "Visual Basic", Tactic: TacticExecution, Platform: []string{"Windows"}},
		{ID: "T1059.007", Name: "JavaScript", Tactic: TacticExecution, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1204", Name: "User Execution", Tactic: TacticExecution, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1204.002", Name: "Malicious File", Tactic: TacticExecution, Platform: []string{"Windows"}},

		// Persistence
		{ID: "T1547", Name: "Boot or Logon Autostart Execution", Tactic: TacticPersistence, Platform: []string{"Windows", "Linux"}},
		{ID: "T1547.001", Name: "Registry Run Keys / Startup Folder", Tactic: TacticPersistence, Platform: []string{"Windows"}},
		{ID: "T1547.004", Name: "Winlogon Helper DLL", Tactic: TacticPersistence, Platform: []string{"Windows"}},
		{ID: "T1547.009", Name: "Shortcut Modification", Tactic: TacticPersistence, Platform: []string{"Windows"}},
		{ID: "T1053", Name: "Scheduled Task/Job", Tactic: TacticPersistence, Platform: []string{"Windows", "Linux"}},
		{ID: "T1053.005", Name: "Scheduled Task", Tactic: TacticPersistence, Platform: []string{"Windows"}},
		{ID: "T1543", Name: "Create or Modify System Process", Tactic: TacticPersistence, Platform: []string{"Windows", "Linux"}},
		{ID: "T1543.003", Name: "Windows Service", Tactic: TacticPersistence, Platform: []string{"Windows"}},
		{ID: "T1136", Name: "Create Account", Tactic: TacticPersistence, Platform: []string{"Windows", "Linux"}},

		// Privilege Escalation
		{ID: "T1055", Name: "Process Injection", Tactic: TacticPrivilegeEscalation, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1055.001", Name: "DLL Injection", Tactic: TacticPrivilegeEscalation, Platform: []string{"Windows"}},
		{ID: "T1055.002", Name: "Portable Executable Injection", Tactic: TacticPrivilegeEscalation, Platform: []string{"Windows"}},
		{ID: "T1055.012", Name: "Process Hollowing", Tactic: TacticPrivilegeEscalation, Platform: []string{"Windows"}},
		{ID: "T1068", Name: "Exploitation for Privilege Escalation", Tactic: TacticPrivilegeEscalation, Platform: []string{"Windows", "Linux"}},
		{ID: "T1134", Name: "Access Token Manipulation", Tactic: TacticPrivilegeEscalation, Platform: []string{"Windows"}},
		{ID: "T1055.004", Name: "Asynchronous Procedure Call", Tactic: TacticPrivilegeEscalation, Platform: []string{"Windows"}},
		{ID: "T1055.015", Name: "ListPlanting", Tactic: TacticPrivilegeEscalation, Platform: []string{"Windows"}},

		// Defense Evasion
		{ID: "T1027", Name: "Obfuscated Files or Information", Tactic: TacticDefenseEvasion, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1027.001", Name: "Binary Padding", Tactic: TacticDefenseEvasion, Platform: []string{"Windows", "Linux"}},
		{ID: "T1027.002", Name: "Software Packing", Tactic: TacticDefenseEvasion, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1027.004", Name: "Compile After Delivery", Tactic: TacticDefenseEvasion, Platform: []string{"Windows", "Linux"}},
		{ID: "T1036", Name: "Masquerading", Tactic: TacticDefenseEvasion, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1036.005", Name: "Match Legitimate Name or Location", Tactic: TacticDefenseEvasion, Platform: []string{"Windows"}},
		{ID: "T1070", Name: "Indicator Removal", Tactic: TacticDefenseEvasion, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1070.001", Name: "Clear Windows Event Logs", Tactic: TacticDefenseEvasion, Platform: []string{"Windows"}},
		{ID: "T1070.004", Name: "File Deletion", Tactic: TacticDefenseEvasion, Platform: []string{"Windows", "Linux"}},
		{ID: "T1562", Name: "Impair Defenses", Tactic: TacticDefenseEvasion, Platform: []string{"Windows", "Linux"}},
		{ID: "T1562.001", Name: "Disable or Modify Tools", Tactic: TacticDefenseEvasion, Platform: []string{"Windows", "Linux"}},
		{ID: "T1140", Name: "Deobfuscate/Decode Files or Information", Tactic: TacticDefenseEvasion, Platform: []string{"Windows", "Linux"}},
		{ID: "T1218", Name: "System Binary Proxy Execution", Tactic: TacticDefenseEvasion, Platform: []string{"Windows"}},
		{ID: "T1218.011", Name: "Rundll32", Tactic: TacticDefenseEvasion, Platform: []string{"Windows"}},
		{ID: "T1218.005", Name: "Mshta", Tactic: TacticDefenseEvasion, Platform: []string{"Windows"}},
		{ID: "T1218.001", Name: "Compiled HTML File", Tactic: TacticDefenseEvasion, Platform: []string{"Windows"}},
		{ID: "T1497", Name: "Virtualization/Sandbox Evasion", Tactic: TacticDefenseEvasion, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1497.001", Name: "System Checks", Tactic: TacticDefenseEvasion, Platform: []string{"Windows", "Linux"}},
		{ID: "T1622", Name: "Debugger Evasion", Tactic: TacticDefenseEvasion, Platform: []string{"Windows", "Linux"}},

		// Credential Access
		{ID: "T1003", Name: "OS Credential Dumping", Tactic: TacticCredentialAccess, Platform: []string{"Windows", "Linux"}},
		{ID: "T1003.001", Name: "LSASS Memory", Tactic: TacticCredentialAccess, Platform: []string{"Windows"}},
		{ID: "T1003.002", Name: "Security Account Manager", Tactic: TacticCredentialAccess, Platform: []string{"Windows"}},
		{ID: "T1003.003", Name: "NTDS", Tactic: TacticCredentialAccess, Platform: []string{"Windows"}},
		{ID: "T1555", Name: "Credentials from Password Stores", Tactic: TacticCredentialAccess, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1555.003", Name: "Credentials from Web Browsers", Tactic: TacticCredentialAccess, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1056", Name: "Input Capture", Tactic: TacticCredentialAccess, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1056.001", Name: "Keylogging", Tactic: TacticCredentialAccess, Platform: []string{"Windows", "Linux", "macOS"}},

		// Discovery
		{ID: "T1082", Name: "System Information Discovery", Tactic: TacticDiscovery, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1083", Name: "File and Directory Discovery", Tactic: TacticDiscovery, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1057", Name: "Process Discovery", Tactic: TacticDiscovery, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1012", Name: "Query Registry", Tactic: TacticDiscovery, Platform: []string{"Windows"}},
		{ID: "T1016", Name: "System Network Configuration Discovery", Tactic: TacticDiscovery, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1049", Name: "System Network Connections Discovery", Tactic: TacticDiscovery, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1033", Name: "System Owner/User Discovery", Tactic: TacticDiscovery, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1087", Name: "Account Discovery", Tactic: TacticDiscovery, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1518", Name: "Software Discovery", Tactic: TacticDiscovery, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1518.001", Name: "Security Software Discovery", Tactic: TacticDiscovery, Platform: []string{"Windows", "Linux", "macOS"}},

		// Lateral Movement
		{ID: "T1021", Name: "Remote Services", Tactic: TacticLateralMovement, Platform: []string{"Windows", "Linux"}},
		{ID: "T1021.002", Name: "SMB/Windows Admin Shares", Tactic: TacticLateralMovement, Platform: []string{"Windows"}},
		{ID: "T1021.006", Name: "Windows Remote Management", Tactic: TacticLateralMovement, Platform: []string{"Windows"}},
		{ID: "T1570", Name: "Lateral Tool Transfer", Tactic: TacticLateralMovement, Platform: []string{"Windows", "Linux"}},

		// Collection
		{ID: "T1113", Name: "Screen Capture", Tactic: TacticCollection, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1115", Name: "Clipboard Data", Tactic: TacticCollection, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1005", Name: "Data from Local System", Tactic: TacticCollection, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1114", Name: "Email Collection", Tactic: TacticCollection, Platform: []string{"Windows"}},

		// Command and Control
		{ID: "T1071", Name: "Application Layer Protocol", Tactic: TacticC2, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1071.001", Name: "Web Protocols", Tactic: TacticC2, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1071.004", Name: "DNS", Tactic: TacticC2, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1573", Name: "Encrypted Channel", Tactic: TacticC2, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1573.001", Name: "Symmetric Cryptography", Tactic: TacticC2, Platform: []string{"Windows", "Linux"}},
		{ID: "T1573.002", Name: "Asymmetric Cryptography", Tactic: TacticC2, Platform: []string{"Windows", "Linux"}},
		{ID: "T1105", Name: "Ingress Tool Transfer", Tactic: TacticC2, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1090", Name: "Proxy", Tactic: TacticC2, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1568", Name: "Dynamic Resolution", Tactic: TacticC2, Platform: []string{"Windows", "Linux"}},
		{ID: "T1568.002", Name: "Domain Generation Algorithms", Tactic: TacticC2, Platform: []string{"Windows", "Linux"}},
		{ID: "T1132", Name: "Data Encoding", Tactic: TacticC2, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1001", Name: "Data Obfuscation", Tactic: TacticC2, Platform: []string{"Windows", "Linux", "macOS"}},

		// Exfiltration
		{ID: "T1041", Name: "Exfiltration Over C2 Channel", Tactic: TacticExfiltration, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1048", Name: "Exfiltration Over Alternative Protocol", Tactic: TacticExfiltration, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1567", Name: "Exfiltration Over Web Service", Tactic: TacticExfiltration, Platform: []string{"Windows", "Linux", "macOS"}},

		// Impact
		{ID: "T1486", Name: "Data Encrypted for Impact", Tactic: TacticImpact, Platform: []string{"Windows", "Linux"}},
		{ID: "T1490", Name: "Inhibit System Recovery", Tactic: TacticImpact, Platform: []string{"Windows", "Linux"}},
		{ID: "T1489", Name: "Service Stop", Tactic: TacticImpact, Platform: []string{"Windows", "Linux"}},
		{ID: "T1499", Name: "Endpoint Denial of Service", Tactic: TacticImpact, Platform: []string{"Windows", "Linux"}},
		{ID: "T1496", Name: "Resource Hijacking", Tactic: TacticImpact, Platform: []string{"Windows", "Linux", "macOS"}},
		{ID: "T1529", Name: "System Shutdown/Reboot", Tactic: TacticImpact, Platform: []string{"Windows", "Linux", "macOS"}},
	}

	for _, t := range techniques {
		db.techniques[t.ID] = t
	}
}

func (db *Database) loadBuiltinMappings() {
	mappings := map[string][]string{
		// Process injection rules
		"PROC_INJECT_REMOTE":    {"T1055.002"},
		"PROC_INJECT_WRITE":     {"T1055.001"},
		"PROC_INJECT_APC":       {"T1055.004"},
		"PROC_INJECT_HOLLOW":    {"T1055.012"},
		"PROC_INJECT_ATHREAD":   {"T1055.004"},

		// Persistence rules
		"PERSIST_RUN_KEY":       {"T1547.001"},
		"PERSIST_STARTUP":       {"T1547.001"},
		"PERSIST_SERVICE":       {"T1543.003"},
		"PERSIST_SCHEDULED":     {"T1053.005"},
		"PERSIST_WINLOGON":      {"T1547.004"},
		"PERSIST_SHORTCUT":      {"T1547.009"},

		// Credential access rules
		"LSASS_ACCESS":          {"T1003.001"},
		"CRED_DUMP_SAM":         {"T1003.002"},
		"CRED_KEYLOG":           {"T1056.001"},
		"CRED_BROWSER":          {"T1555.003"},

		// Defense evasion rules
		"DEFENSE_EVASION_DISABLE": {"T1562.001"},
		"EVASION_PACKING":       {"T1027.002"},
		"EVASION_OBFUSCATE":     {"T1027"},
		"EVASION_MASQUERADE":    {"T1036"},
		"EVASION_VM_DETECT":     {"T1497.001"},
		"EVASION_DEBUG_DETECT":  {"T1622"},
		"EVASION_TIMING":        {"T1497.001"},
		"EVASION_CLEAR_LOGS":    {"T1070.001"},
		"EVASION_DELETE_FILES":  {"T1070.004"},
		"EVASION_PROX_EXEC":     {"T1218"},

		// Execution rules
		"SUSP_SCRIPT_EXEC":      {"T1059"},
		"SUSP_CHILD_PROCESS":    {"T1204.002"},
		"EXEC_POWERSHELL":       {"T1059.001"},
		"EXEC_CMD":              {"T1059.003"},

		// C2 rules
		"NET_DNS_TUNNEL":        {"T1071.004"},
		"NET_C2_BEACON":         {"T1071.001"},
		"NET_DGA":               {"T1568.002"},
		"NET_DOWNLOAD":          {"T1105"},
		"CRYPTO_MINING":         {"T1496"},

		// Impact rules
		"FILE_ENCRYPT_RANSOM":   {"T1486"},
		"IMPACT_SERVICE_STOP":   {"T1489"},
		"IMPACT_SHUTDOWN":       {"T1529"},
		"IMPACT_RECOVERY":       {"T1490"},

		// Discovery rules
		"DISC_SYSINFO":          {"T1082"},
		"DISC_FILES":            {"T1083"},
		"DISC_PROCESSES":        {"T1057"},
		"DISC_NETWORK":          {"T1016"},
		"DISC_SECURITY_SW":      {"T1518.001"},
		"DISC_REGISTRY":         {"T1012"},
	}

	db.mappings = mappings
}

// GenerateMatrix generates a text-based ATT&CK matrix.
func (db *Database) GenerateMatrix(coverage *CoverageReport) string {
	var sb strings.Builder

	sb.WriteString("=== MITRE ATT&CK Coverage Matrix ===\n\n")

	for _, tactic := range AllTactics() {
		techniques := db.GetTechniquesByTactic(tactic)
		detected := coverage.TacticCoverage[string(tactic)]

		sb.WriteString(fmt.Sprintf("[%s] (%d/%d detected)\n", TacticName(tactic), detected, len(techniques)))

		for _, tech := range techniques {
			marker := "  "
			for _, m := range coverage.Techniques {
				if m.TechniqueID == tech.ID {
					marker = "✓ "
					break
				}
			}
			sb.WriteString(fmt.Sprintf("  %s%s %s\n", marker, tech.ID, tech.Name))
		}
		sb.WriteString("\n")
	}

	return sb.String()
}
