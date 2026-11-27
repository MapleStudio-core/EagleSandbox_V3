// Package report provides comprehensive report generation for EagleSandbox.
//
// It generates detailed analysis reports in multiple formats (JSON, HTML, PDF)
// with executive summaries, technical details, MITRE ATT&CK mappings, and
// actionable remediation recommendations.
package report

import (
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Report types
// ---------------------------------------------------------------------------

// ReportFormat defines the output format.
type ReportFormat string

const (
	FormatJSON   ReportFormat = "json"
	FormatHTML   ReportFormat = "html"
	FormatPDF    ReportFormat = "pdf"
	FormatSTIX   ReportFormat = "stix"
	FormatMAEC   ReportFormat = "maec"
)

// ReportConfig configures report generation.
type ReportConfig struct {
	Format       ReportFormat `json:"format"`
	IncludeRaw   bool         `json:"include_raw"`
	IncludePCAP  bool         `json:"include_pcap"`
	IncludeScreenshots bool  `json:"include_screenshots"`
	Verbose      bool         `json:"verbose"`
	Language     string       `json:"language"` // "en", "zh", "ja"
	Theme        string       `json:"theme"`    // "light", "dark", "terminal"
}

// DefaultReportConfig returns default report configuration.
func DefaultReportConfig() ReportConfig {
	return ReportConfig{
		Format:           FormatJSON,
		IncludeRaw:       false,
		IncludePCAP:      false,
		IncludeScreenshots: true,
		Verbose:          false,
		Language:         "en",
		Theme:            "light",
	}
}

// ---------------------------------------------------------------------------
// Report structure
// ---------------------------------------------------------------------------

// Report represents a complete analysis report.
type Report struct {
	// Metadata
	ID          string    `json:"id"`
	GeneratedAt time.Time `json:"generated_at"`
	Version     string    `json:"version"`
	Engine      string    `json:"engine"`

	// Sample info
	Sample SampleInfo `json:"sample"`

	// Executive summary
	Summary ExecutiveSummary `json:"summary"`

	// Detailed sections
	Behavior   BehaviorSection   `json:"behavior"`
	Evasion    EvasionSection    `json:"evasion"`
	Containment ContainmentSection `json:"containment"`
	Network    NetworkSection    `json:"network"`
	Filesystem FilesystemSection `json:"filesystem"`
	Registry   RegistrySection   `json:"registry"`
	Process    ProcessSection    `json:"process"`
	Crypto     CryptoSection     `json:"crypto"`

	// MITRE ATT&CK
	MitreAttack MitreSection `json:"mitre_attack"`

	// IOCs
	IOCs IOCSection `json:"iocs"`

	// Signatures
	Signatures SignatureSection `json:"signatures"`

	// Recommendations
	Recommendations []Recommendation `json:"recommendations"`

	// Raw data
	RawData map[string]interface{} `json:"raw_data,omitempty"`
}

// SampleInfo contains sample metadata.
type SampleInfo struct {
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	Size      int64     `json:"size"`
	SHA256    string    `json:"sha256"`
	MD5       string    `json:"md5"`
	SHA1      string    `json:"sha1"`
	Type      string    `json:"type"`
	Magic     string    `json:"magic"`
	SSDeep    string    `json:"ssdeep,omitempty"`
	Tags      []string  `json:"tags"`
	FirstSeen time.Time `json:"first_seen"`
}

// ExecutiveSummary provides a high-level overview.
type ExecutiveSummary struct {
	Verdict     string  `json:"verdict"`
	Score       float64 `json:"score"`
	Confidence  float64 `json:"confidence"`
	Description string  `json:"description"`
	KeyFindings []string `json:"key_findings"`
	RiskLevel   string  `json:"risk_level"` // "critical", "high", "medium", "low", "info"
	ThreatType  string  `json:"threat_type"` // "ransomware", "trojan", "worm", etc.
	Family      string  `json:"family,omitempty"`
}

// BehaviorSection contains behavioral analysis.
type BehaviorSection struct {
	Overview     string          `json:"overview"`
	IOARules     []IOAFinding    `json:"ioa_rules"`
	Sequences    []Sequence      `json:"sequences"`
	APICalls     map[string]int64 `json:"api_calls"`
	Anomalies    []AnomalyFinding `json:"anomalies"`
}

// EvasionSection contains anti-analysis findings.
type EvasionSection struct {
	Overview        string          `json:"overview"`
	ChecksDetected  int             `json:"checks_detected"`
	ChecksSuppressed int            `json:"checks_suppressed"`
	Categories      map[string]int  `json:"categories"`
	Details         []EvasionFinding `json:"details"`
}

// ContainmentSection contains containment results.
type ContainmentSection struct {
	Overview       string             `json:"overview"`
	EscapeAttempts int                `json:"escape_attempts"`
	Score          float64            `json:"score"`
	Passed         bool               `json:"passed"`
	Vectors        []ContainmentVector `json:"vectors"`
}

// NetworkSection contains network analysis.
type NetworkSection struct {
	Overview      string           `json:"overview"`
	Connections   []ConnectionInfo `json:"connections"`
	DNSQueries    []DNSInfo        `json:"dns_queries"`
	HTTPTraffic   []HTTPInfo       `json:"http_traffic"`
	TLSTraffic    []TLSInfo        `json:"tls_traffic"`
	Threats       []NetworkThreat  `json:"threats"`
	Stats         NetworkStats     `json:"stats"`
}

// FilesystemSection contains filesystem analysis.
type FilesystemSection struct {
	Overview    string         `json:"overview"`
	FilesCreated []FileInfo    `json:"files_created"`
	FilesModified []FileInfo   `json:"files_modified"`
	FilesDeleted []FileInfo    `json:"files_deleted"`
	Threats     []FileThreatInfo `json:"threats"`
}

// RegistrySection contains registry analysis.
type RegistrySection struct {
	Overview    string         `json:"overview"`
	KeysCreated []RegInfo      `json:"keys_created"`
	ValuesSet   []RegInfo      `json:"values_set"`
	Threats     []RegThreatInfo `json:"threats"`
}

// ProcessSection contains process analysis.
type ProcessSection struct {
	Overview    string             `json:"overview"`
	Processes   []ProcessInfo      `json:"processes"`
	Injections  []InjectionInfo    `json:"injections"`
	Sideloading []SideloadInfo     `json:"sideloading"`
}

// CryptoSection contains cryptographic analysis.
type CryptoSection struct {
	Overview    string          `json:"overview"`
	Algorithms  []string        `json:"algorithms"`
	Operations  map[string]int  `json:"operations"`
	Threats     []CryptoThreatInfo `json:"threats"`
}

// MitreSection contains MITRE ATT&CK mapping.
type MitreSection struct {
	Techniques []MitreTechniqueInfo `json:"techniques"`
	Tactics    map[string]int       `json:"tactics"`
	Coverage   float64              `json:"coverage"`
}

// IOCSection contains Indicators of Compromise.
type IOCSection struct {
	IPs      []IOCEntry `json:"ips"`
	Domains  []IOCEntry `json:"domains"`
	URLs     []IOCEntry `json:"urls"`
	Hashes   []IOCEntry `json:"hashes"`
	Mutexes  []IOCEntry `json:"mutexes"`
	Files    []IOCEntry `json:"files"`
}

// SignatureSection contains matched signatures.
type SignatureSection struct {
	Matched    []SignatureInfo `json:"matched"`
	TotalRules int             `json:"total_rules"`
	MatchRate  float64         `json:"match_rate"`
}

// Recommendation contains a remediation recommendation.
type Recommendation struct {
	Priority    string `json:"priority"` // "critical", "high", "medium", "low"
	Category    string `json:"category"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Action      string `json:"action"`
}

// ---------------------------------------------------------------------------
// Detail types
// ---------------------------------------------------------------------------

type IOAFinding struct {
	RuleID      string    `json:"rule_id"`
	Name        string    `json:"name"`
	Category    string    `json:"category"`
	Severity    string    `json:"severity"`
	Confidence  float64   `json:"confidence"`
	Description string    `json:"description"`
	Process     string    `json:"process"`
	Timestamp   time.Time `json:"timestamp"`
	MitreID     string    `json:"mitre_id"`
}

type Sequence struct {
	Name        string  `json:"name"`
	Description string  `json:"description"`
	Steps       []Step  `json:"steps"`
	Severity    string  `json:"severity"`
	Confidence  float64 `json:"confidence"`
}

type Step struct {
	Index       int       `json:"index"`
	Description string    `json:"description"`
	Timestamp   time.Time `json:"timestamp"`
	Process     string    `json:"process"`
	API         string    `json:"api"`
}

type AnomalyFinding struct {
	Type        string    `json:"type"`
	Description string    `json:"description"`
	Severity    string    `json:"severity"`
	Timestamp   time.Time `json:"timestamp"`
}

type EvasionFinding struct {
	Category    string  `json:"category"`
	Name        string  `json:"name"`
	Description string  `json:"description"`
	Detected    bool    `json:"detected"`
	Suppressed  bool    `json:"suppressed"`
	Confidence  float64 `json:"confidence"`
}

type ContainmentVector struct {
	Vector      string `json:"vector"`
	Description string `json:"description"`
	Blocked     bool   `json:"blocked"`
	Severity    string `json:"severity"`
}

type ConnectionInfo struct {
	Process     string    `json:"process"`
	LocalAddr   string    `json:"local_addr"`
	RemoteAddr  string    `json:"remote_addr"`
	RemotePort  uint16    `json:"remote_port"`
	Protocol    string    `json:"protocol"`
	BytesSent   int64     `json:"bytes_sent"`
	BytesRecv   int64     `json:"bytes_recv"`
	Timestamp   time.Time `json:"timestamp"`
}

type DNSInfo struct {
	Process   string    `json:"process"`
	Query     string    `json:"query"`
	Type      string    `json:"type"`
	Response  string    `json:"response"`
	Timestamp time.Time `json:"timestamp"`
}

type HTTPInfo struct {
	Process    string `json:"process"`
	Method     string `json:"method"`
	URL        string `json:"url"`
	Host       string `json:"host"`
	UserAgent  string `json:"user_agent"`
	StatusCode uint16 `json:"status_code"`
}

type TLSInfo struct {
	Process    string `json:"process"`
	SNI        string `json:"sni"`
	Version    string `json:"version"`
	Cipher     string `json:"cipher"`
	CertIssuer string `json:"cert_issuer"`
	SelfSigned bool   `json:"self_signed"`
}

type NetworkThreat struct {
	Type        string  `json:"type"`
	Process     string  `json:"process"`
	Confidence  float64 `json:"confidence"`
	Description string  `json:"description"`
	RemoteAddr  string  `json:"remote_addr"`
	MitreID     string  `json:"mitre_id"`
}

type NetworkStats struct {
	TotalBytesSent int64 `json:"total_bytes_sent"`
	TotalBytesRecv int64 `json:"total_bytes_recv"`
	UniqueIPs      int   `json:"unique_ips"`
	UniqueDomains  int   `json:"unique_domains"`
	TotalConns     int   `json:"total_connections"`
}

type FileInfo struct {
	Process   string    `json:"process"`
	Path      string    `json:"path"`
	Size      int64     `json:"size"`
	Timestamp time.Time `json:"timestamp"`
}

type FileThreatInfo struct {
	Type        string  `json:"type"`
	Process     string  `json:"process"`
	Confidence  float64 `json:"confidence"`
	Description string  `json:"description"`
	FilePath    string  `json:"file_path"`
	MitreID     string  `json:"mitre_id"`
}

type RegInfo struct {
	Process   string `json:"process"`
	KeyPath   string `json:"key_path"`
	ValueName string `json:"value_name,omitempty"`
	ValueData string `json:"value_data,omitempty"`
}

type RegThreatInfo struct {
	Type        string  `json:"type"`
	Process     string  `json:"process"`
	Confidence  float64 `json:"confidence"`
	Description string  `json:"description"`
	KeyPath     string  `json:"key_path"`
	MitreID     string  `json:"mitre_id"`
}

type ProcessInfo struct {
	PID         uint32 `json:"pid"`
	ParentPID   uint32 `json:"parent_pid"`
	Name        string `json:"name"`
	Path        string `json:"path"`
	CommandLine string `json:"command_line"`
}

type InjectionInfo struct {
	Pattern     string  `json:"pattern"`
	Source      string  `json:"source"`
	Target      string  `json:"target"`
	Confidence  float64 `json:"confidence"`
	Description string  `json:"description"`
	MitreID     string  `json:"mitre_id"`
}

type SideloadInfo struct {
	Process    string  `json:"process"`
	DLLPath    string  `json:"dll_path"`
	Confidence float64 `json:"confidence"`
}

type CryptoThreatInfo struct {
	Type        string  `json:"type"`
	Process     string  `json:"process"`
	Confidence  float64 `json:"confidence"`
	Description string  `json:"description"`
	Algorithm   string  `json:"algorithm"`
}

type MitreTechniqueInfo struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Tactic      string   `json:"tactic"`
	Confidence  float64  `json:"confidence"`
	Evidence    []string `json:"evidence"`
}

type IOCEntry struct {
	Type    string `json:"type"`
	Value   string `json:"value"`
	Context string `json:"context"`
}

type SignatureInfo struct {
	Name        string  `json:"name"`
	Description string  `json:"description"`
	Severity    string  `json:"severity"`
	Confidence  float64 `json:"confidence"`
	Category    string  `json:"category"`
	MitreID     string  `json:"mitre_id"`
}

// ---------------------------------------------------------------------------
// Report generator
// ---------------------------------------------------------------------------

// Generator generates analysis reports.
type Generator struct {
	config ReportConfig
}

// NewGenerator creates a new report generator.
func NewGenerator(config ReportConfig) *Generator {
	return &Generator{config: config}
}

// GenerateJSON generates a JSON report.
func (g *Generator) GenerateJSON(report *Report, w io.Writer) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(report)
}

// GenerateHTML generates an HTML report.
func (g *Generator) GenerateHTML(report *Report, w io.Writer) error {
	tmpl := template.Must(template.New("report").Funcs(template.FuncMap{
		"severityColor": severityColor,
		"verdictColor":  verdictColor,
		"formatBytes":   formatBytes,
		"formatTime":    formatTime,
		"truncate":      truncate,
		"join":          strings.Join,
	}).Parse(htmlTemplate))

	return tmpl.Execute(w, report)
}

// GenerateToFile generates a report and writes it to a file.
func (g *Generator) GenerateToFile(report *Report, outputPath string) error {
	// Ensure directory exists
	if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
		return fmt.Errorf("failed to create output directory: %w", err)
	}

	f, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("failed to create output file: %w", err)
	}
	defer f.Close()

	switch g.config.Format {
	case FormatJSON:
		return g.GenerateJSON(report, f)
	case FormatHTML:
		return g.GenerateHTML(report, f)
	default:
		return fmt.Errorf("unsupported format: %s", g.config.Format)
	}
}

// GenerateSummary generates a text summary of the report.
func GenerateSummary(report *Report) string {
	var sb strings.Builder

	sb.WriteString("=== EagleSandbox Analysis Report ===\n\n")
	sb.WriteString(fmt.Sprintf("Sample: %s\n", report.Sample.Name))
	sb.WriteString(fmt.Sprintf("SHA256: %s\n", report.Sample.SHA256))
	sb.WriteString(fmt.Sprintf("Size: %s\n", formatBytes(report.Sample.Size)))
	sb.WriteString(fmt.Sprintf("Type: %s\n\n", report.Sample.Type))

	sb.WriteString(fmt.Sprintf("Verdict: %s (Score: %.1f/10)\n",
		strings.ToUpper(report.Summary.Verdict), report.Summary.Score))
	sb.WriteString(fmt.Sprintf("Confidence: %.0f%%\n", report.Summary.Confidence*100))
	sb.WriteString(fmt.Sprintf("Risk Level: %s\n\n", strings.ToUpper(report.Summary.RiskLevel)))

	if len(report.Summary.KeyFindings) > 0 {
		sb.WriteString("Key Findings:\n")
		for i, finding := range report.Summary.KeyFindings {
			sb.WriteString(fmt.Sprintf("  %d. %s\n", i+1, finding))
		}
		sb.WriteString("\n")
	}

	if len(report.MitreAttack.Techniques) > 0 {
		sb.WriteString("MITRE ATT&CK Techniques:\n")
		for _, tech := range report.MitreAttack.Techniques {
			sb.WriteString(fmt.Sprintf("  [%s] %s (%s)\n", tech.ID, tech.Name, tech.Tactic))
		}
		sb.WriteString("\n")
	}

	if len(report.Recommendations) > 0 {
		sb.WriteString("Recommendations:\n")
		for _, rec := range report.Recommendations {
			sb.WriteString(fmt.Sprintf("  [%s] %s: %s\n", rec.Priority, rec.Title, rec.Action))
		}
	}

	return sb.String()
}

// ---------------------------------------------------------------------------
// HTML template
// ---------------------------------------------------------------------------

var htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>EagleSandbox Report - {{.Sample.Name}}</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f5f5f5; color: #333; line-height: 1.6; }
        .container { max-width: 1200px; margin: 0 auto; padding: 20px; }
        .header { background: linear-gradient(135deg, #1a1a2e, #16213e); color: white; padding: 30px; border-radius: 8px; margin-bottom: 20px; }
        .header h1 { font-size: 24px; margin-bottom: 10px; }
        .header .meta { opacity: 0.8; font-size: 14px; }
        .card { background: white; border-radius: 8px; padding: 20px; margin-bottom: 20px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        .card h2 { font-size: 18px; margin-bottom: 15px; padding-bottom: 10px; border-bottom: 2px solid #eee; }
        .verdict { display: inline-block; padding: 8px 16px; border-radius: 4px; font-weight: bold; font-size: 16px; }
        .verdict-malicious { background: #fee; color: #c00; }
        .verdict-suspicious { background: #fff3e0; color: #e65100; }
        .verdict-clean { background: #e8f5e9; color: #2e7d32; }
        .verdict-unknown { background: #e3f2fd; color: #1565c0; }
        .score { font-size: 48px; font-weight: bold; text-align: center; padding: 20px; }
        .severity-critical { color: #c00; }
        .severity-high { color: #e65100; }
        .severity-medium { color: #f57f17; }
        .severity-low { color: #2e7d32; }
        table { width: 100%; border-collapse: collapse; margin-top: 10px; }
        th, td { padding: 10px; text-align: left; border-bottom: 1px solid #eee; }
        th { background: #f5f5f5; font-weight: 600; }
        .finding { padding: 10px; margin: 5px 0; border-radius: 4px; border-left: 4px solid; }
        .finding-critical { border-color: #c00; background: #fee; }
        .finding-high { border-color: #e65100; background: #fff3e0; }
        .finding-medium { border-color: #f57f17; background: #fffde7; }
        .finding-low { border-color: #2e7d32; background: #e8f5e9; }
        .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 20px; }
        .stat { text-align: center; padding: 15px; }
        .stat-value { font-size: 32px; font-weight: bold; color: #1a1a2e; }
        .stat-label { font-size: 14px; color: #666; }
        .tag { display: inline-block; padding: 2px 8px; border-radius: 3px; font-size: 12px; background: #e3f2fd; color: #1565c0; margin: 2px; }
        .mitre-badge { display: inline-block; padding: 2px 6px; border-radius: 3px; font-size: 11px; background: #1a1a2e; color: white; margin: 2px; }
        code { background: #f5f5f5; padding: 2px 6px; border-radius: 3px; font-size: 13px; }
        .recommendation { padding: 15px; margin: 10px 0; border-radius: 4px; border-left: 4px solid #1565c0; background: #e3f2fd; }
        .recommendation h4 { margin-bottom: 5px; }
        .footer { text-align: center; padding: 20px; color: #666; font-size: 12px; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>EagleSandbox Analysis Report</h1>
            <div class="meta">
                <div>Sample: <strong>{{.Sample.Name}}</strong></div>
                <div>SHA256: <code>{{.Sample.SHA256}}</code></div>
                <div>Generated: {{formatTime .GeneratedAt}}</div>
            </div>
        </div>

        <div class="card">
            <h2>Executive Summary</h2>
            <div class="grid">
                <div>
                    <span class="verdict verdict-{{.Summary.Verdict}}">{{.Summary.Verdict}}</span>
                    <p style="margin-top: 15px;">{{.Summary.Description}}</p>
                </div>
                <div class="stat">
                    <div class="score">{{printf "%.1f" .Summary.Score}}<span style="font-size:20px">/10</span></div>
                    <div class="stat-label">Threat Score</div>
                </div>
            </div>
            {{if .Summary.KeyFindings}}
            <h3 style="margin-top: 20px;">Key Findings</h3>
            <ul>
                {{range .Summary.KeyFindings}}<li>{{.}}</li>{{end}}
            </ul>
            {{end}}
        </div>

        {{if .Behavior.IOARules}}
        <div class="card">
            <h2>Behavioral Analysis</h2>
            <p>{{.Behavior.Overview}}</p>
            {{range .Behavior.IOARules}}
            <div class="finding finding-{{.Severity}}">
                <strong>{{.Name}}</strong> <span class="tag">{{.Severity}}</span>
                {{if .MitreID}}<span class="mitre-badge">{{.MitreID}}</span>{{end}}
                <p>{{.Description}}</p>
                <small>Process: {{.Process}} | Confidence: {{printf "%.0f" .Confidence}}%</small>
            </div>
            {{end}}
        </div>
        {{end}}

        {{if .Network.Connections}}
        <div class="card">
            <h2>Network Activity</h2>
            <p>{{.Network.Overview}}</p>
            <div class="grid">
                <div class="stat"><div class="stat-value">{{.Network.Stats.TotalConns}}</div><div class="stat-label">Connections</div></div>
                <div class="stat"><div class="stat-value">{{.Network.Stats.UniqueIPs}}</div><div class="stat-label">Unique IPs</div></div>
                <div class="stat"><div class="stat-value">{{.Network.Stats.UniqueDomains}}</div><div class="stat-label">Domains</div></div>
                <div class="stat"><div class="stat-value">{{formatBytes .Network.Stats.TotalBytesSent}}</div><div class="stat-label">Data Sent</div></div>
            </div>
            {{if .Network.Threats}}
            <h3 style="margin-top: 15px;">Network Threats</h3>
            {{range .Network.Threats}}
            <div class="finding finding-high">
                <strong>{{.Type}}</strong> - {{.Description}}
                <br><small>Process: {{.Process}} | Remote: {{.RemoteAddr}}</small>
            </div>
            {{end}}
            {{end}}
        </div>
        {{end}}

        {{if .MitreAttack.Techniques}}
        <div class="card">
            <h2>MITRE ATT&CK Mapping</h2>
            <table>
                <tr><th>Technique</th><th>Tactic</th><th>Confidence</th></tr>
                {{range .MitreAttack.Techniques}}
                <tr>
                    <td><span class="mitre-badge">{{.ID}}</span> {{.Name}}</td>
                    <td>{{.Tactic}}</td>
                    <td>{{printf "%.0f" .Confidence}}%</td>
                </tr>
                {{end}}
            </table>
        </div>
        {{end}}

        {{if .Recommendations}}
        <div class="card">
            <h2>Recommendations</h2>
            {{range .Recommendations}}
            <div class="recommendation">
                <h4>[{{.Priority}}] {{.Title}}</h4>
                <p>{{.Description}}</p>
                <p><strong>Action:</strong> {{.Action}}</p>
            </div>
            {{end}}
        </div>
        {{end}}

        <div class="footer">
            <p>Generated by EagleSandbox v3.0 | {{formatTime .GeneratedAt}}</p>
        </div>
    </div>
</body>
</html>`

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

func severityColor(severity string) string {
	switch severity {
	case "critical":
		return "#c00"
	case "high":
		return "#e65100"
	case "medium":
		return "#f57f17"
	case "low":
		return "#2e7d32"
	default:
		return "#666"
	}
}

func verdictColor(verdict string) string {
	switch verdict {
	case "malicious":
		return "#c00"
	case "suspicious":
		return "#e65100"
	case "clean":
		return "#2e7d32"
	default:
		return "#1565c0"
	}
}

func formatBytes(bytes int64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%d B", bytes)
	}
	div, exp := int64(unit), 0
	for n := bytes / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(bytes)/float64(div), "KMGTPE"[exp])
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return "N/A"
	}
	return t.Format("2006-01-02 15:04:05")
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}

// Ensure unused imports are used
var _ = sort.Strings
