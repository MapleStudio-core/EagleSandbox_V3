// Package orchestrator provides the main analysis orchestration engine
// for the EagleSandbox control plane.
//
// It coordinates the entire analysis pipeline: sample preparation,
// environment setup, agent deployment, monitoring, collection, and
// report generation.
package orchestrator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// Analysis job
// ---------------------------------------------------------------------------

// JobState represents the state of an analysis job.
type JobState string

const (
	JobStatePending    JobState = "pending"
	JobStatePreparing  JobState = "preparing"
	JobStateRunning    JobState = "running"
	JobStateCollecting JobState = "collecting"
	JobStateAnalyzing  JobState = "analyzing"
	JobStateCompleted  JobState = "completed"
	JobStateFailed     JobState = "failed"
	JobStateTimeout    JobState = "timeout"
	JobStateCancelled  JobState = "cancelled"
)

// AnalysisJob represents a single analysis job.
type AnalysisJob struct {
	ID          string            `json:"id"`
	SamplePath  string            `json:"sample_path"`
	SampleHash  string            `json:"sample_hash"`
	SampleName  string            `json:"sample_name"`
	SampleSize  int64             `json:"sample_size"`
	SampleType  string            `json:"sample_type"` // "pe", "elf", "script", "document", etc.
	State       JobState          `json:"state"`
	Priority    int               `json:"priority"`
	Tags        []string          `json:"tags"`
	Options     AnalysisOptions   `json:"options"`
	CreatedAt   time.Time         `json:"created_at"`
	StartedAt   *time.Time        `json:"started_at,omitempty"`
	CompletedAt *time.Time        `json:"completed_at,omitempty"`
	Error       string            `json:"error,omitempty"`
	Results     *AnalysisResults  `json:"results,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// AnalysisOptions configures the analysis behavior.
type AnalysisOptions struct {
	// Timing
	TimeoutSeconds    int  `json:"timeout_seconds"`
	PostExecSeconds   int  `json:"post_exec_seconds"` // Time after execution to keep monitoring
	PreExecSeconds    int  `json:"pre_exec_seconds"`  // Time before execution to establish baseline

	// Execution
	Arguments         string `json:"arguments"`
	WorkingDirectory  string `json:"working_directory"`
	RunAsAdmin        bool   `json:"run_as_admin"`
	AutoExtract       bool   `json:"auto_extract"`     // Auto-extract archives
	DropToDisk        bool   `json:"drop_to_disk"`      // Write sample to disk before execution

	// Environment
	Environment       string `json:"environment"`       // "windows10", "windows11", etc.
	NetworkEnabled    bool   `json:"network_enabled"`
	InternetAccess    bool   `json:"internet_access"`
	DNSInterception   bool   `json:"dns_interception"`
	HTTPInterception  bool   `json:"http_interception"`

	// Anti-evasion
	HideVMFingerprints bool `json:"hide_vm_fingerprints"`
	NormalizeTiming    bool `json:"normalize_timing"`
	FakeMouseActivity  bool `json:"fake_mouse_activity"`
	SeedArtifacts      bool `json:"seed_artifacts"`
	AntiAntiDebug      bool `json:"anti_anti_debug"`
	AntiAntiVM         bool `json:"anti_anti_vm"`

	// Containment
	StrictContainment  bool `json:"strict_containment"`
	NetworkContainment bool `json:"network_containment"`
	FilesystemSnapshot bool `json:"filesystem_snapshot"`
	RegistrySnapshot   bool `json:"registry_snapshot"`
}

// DefaultAnalysisOptions returns default analysis options.
func DefaultAnalysisOptions() AnalysisOptions {
	return AnalysisOptions{
		TimeoutSeconds:     300,
		PostExecSeconds:    60,
		PreExecSeconds:     10,
		RunAsAdmin:         false,
		AutoExtract:        true,
		DropToDisk:         true,
		Environment:        "windows10",
		NetworkEnabled:     true,
		InternetAccess:     false,
		DNSInterception:    true,
		HTTPInterception:   true,
		HideVMFingerprints: true,
		NormalizeTiming:    true,
		FakeMouseActivity:  true,
		SeedArtifacts:      true,
		AntiAntiDebug:      true,
		AntiAntiVM:         true,
		StrictContainment:  true,
		NetworkContainment: true,
		FilesystemSnapshot: true,
		RegistrySnapshot:   true,
	}
}

// ---------------------------------------------------------------------------
// Analysis results
// ---------------------------------------------------------------------------

// AnalysisResults contains the complete analysis results.
type AnalysisResults struct {
	// Summary
	Score          float64         `json:"score"`           // 0.0 - 10.0
	Verdict        string          `json:"verdict"`         // "malicious", "suspicious", "clean", "unknown"
	Confidence     float64         `json:"confidence"`      // 0.0 - 1.0
	ExecutionTime  float64         `json:"execution_time"`  // seconds
	FirstSeen      time.Time       `json:"first_seen"`

	// Detailed findings
	Behavior       *BehaviorReport  `json:"behavior"`
	Evasion        *EvasionReport   `json:"evasion"`
	Containment    *ContainReport   `json:"containment"`
	Network        *NetworkReport   `json:"network"`
	Filesystem     *FilesystemReport `json:"filesystem"`
	Registry       *RegistryReport  `json:"registry"`
	Process        *ProcessReport   `json:"process"`
	Crypto         *CryptoReport    `json:"crypto"`

	// MITRE ATT&CK
	MitreTechniques []MitreTechnique `json:"mitre_techniques"`

	// IOCs
	IOCs []IOC `json:"iocs"`

	// Signatures matched
	Signatures []SignatureMatch `json:"signatures"`

	// Screenshots
	Screenshots []string `json:"screenshots"`

	// PCAP path
	PCAPPath string `json:"pcap_path,omitempty"`

	// Raw logs
	RawLogs map[string]string `json:"raw_logs,omitempty"`
}

// BehaviorReport contains behavioral analysis results.
type BehaviorReport struct {
	IOARules    []IOARuleMatch    `json:"ioa_rules"`
	Sequences   []BehaviorSequence `json:"sequences"`
	Anomalies   []Anomaly         `json:"anomalies"`
	APIStats    map[string]int64  `json:"api_stats"`
}

// EvasionReport contains anti-analysis detection results.
type EvasionReport struct {
	ChecksDetected    int      `json:"checks_detected"`
	ChecksSuppressed  int      `json:"checks_suppressed"`
	EnvironmentChecks int      `json:"environment_checks"`
	TimingChecks      int      `json:"timing_checks"`
	DebugChecks       int      `json:"debug_checks"`
	VMChecks          int      `json:"vm_checks"`
	NetworkChecks     int      `json:"network_checks"`
	Details           []EvasionDetail `json:"details"`
}

// ContainmentReport contains containment effectiveness results.
type ContainmentReport struct {
	EscapeAttempts    int      `json:"escape_attempts"`
	EscapeVectors     []string `json:"escape_vectors"`
	ContainmentScore  float64  `json:"containment_score"` // 0.0 - 1.0
	ContainmentPassed bool     `json:"containment_passed"`
	Details           []ContainmentDetail `json:"details"`
}

// NetworkReport contains network analysis results.
type NetworkReport struct {
	Connections     []ConnectionRecord `json:"connections"`
	DNSQueries      []DNSRecord        `json:"dns_queries"`
	HTTPRequests    []HTTPRequest      `json:"http_requests"`
	TLSConnections  []TLSRecord        `json:"tls_connections"`
	Threats         []NetThreat        `json:"threats"`
	TotalBytesSent  int64              `json:"total_bytes_sent"`
	TotalBytesRecv  int64              `json:"total_bytes_recv"`
	UniqueIPs       int                `json:"unique_ips"`
	UniqueDomains   int                `json:"unique_domains"`
}

// FilesystemReport contains filesystem analysis results.
type FilesystemReport struct {
	FilesCreated    []FileRecord `json:"files_created"`
	FilesModified   []FileRecord `json:"files_modified"`
	FilesDeleted    []FileRecord `json:"files_deleted"`
	Threats         []FileThreat `json:"threats"`
	DiffSummary     string       `json:"diff_summary"`
}

// RegistryReport contains registry analysis results.
type RegistryReport struct {
	KeysCreated     []RegRecord `json:"keys_created"`
	KeysDeleted     []RegRecord `json:"keys_deleted"`
	ValuesSet       []RegRecord `json:"values_set"`
	ValuesDeleted   []RegRecord `json:"values_deleted"`
	Threats         []RegThreat `json:"threats"`
	DiffSummary     string      `json:"diff_summary"`
}

// ProcessReport contains process analysis results.
type ProcessReport struct {
	ProcessesCreated []ProcessRecord `json:"processes_created"`
	ProcessesTerminated []ProcessRecord `json:"processes_terminated"`
	InjectionFindings []InjectionFinding `json:"injection_findings"`
	SideloadFindings  []SideloadFinding `json:"sideload_findings"`
	UnhookFindings    []UnhookFinding `json:"unhook_findings"`
}

// CryptoReport contains cryptographic behavior analysis.
type CryptoReport struct {
	AlgorithmsUsed  []string `json:"algorithms_used"`
	KeysGenerated   int      `json:"keys_generated"`
	EncryptOps      int      `json:"encrypt_ops"`
	DecryptOps      int      `json:"decrypt_ops"`
	HashOps         int      `json:"hash_ops"`
	SuspiciousCrypto []CryptoThreat `json:"suspicious_crypto"`
}

// ---------------------------------------------------------------------------
// Supporting types
// ---------------------------------------------------------------------------

// IOARuleMatch represents a matched IOA rule.
type IOARuleMatch struct {
	RuleID      string    `json:"rule_id"`
	RuleName    string    `json:"rule_name"`
	Category    string    `json:"category"`
	Severity    string    `json:"severity"` // "low", "medium", "high", "critical"
	Confidence  float64   `json:"confidence"`
	Timestamp   time.Time `json:"timestamp"`
	ProcessID   uint32    `json:"process_id"`
	ProcessName string    `json:"process_name"`
	Details     string    `json:"details"`
	MitreID     string    `json:"mitre_id"`
}

// BehaviorSequence represents a sequence of related behaviors.
type BehaviorSequence struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Steps       []BehaviorStep `json:"steps"`
	Severity    string         `json:"severity"`
	Confidence  float64        `json:"confidence"`
	MitreID     string         `json:"mitre_id"`
}

// BehaviorStep represents a single step in a behavior sequence.
type BehaviorStep struct {
	Index       int       `json:"index"`
	Description string    `json:"description"`
	Timestamp   time.Time `json:"timestamp"`
	ProcessID   uint32    `json:"process_id"`
	API         string    `json:"api"`
	Details     string    `json:"details"`
}

// Anomaly represents a detected anomaly.
type Anomaly struct {
	Type        string    `json:"type"`
	Description string    `json:"description"`
	Severity    string    `json:"severity"`
	Timestamp   time.Time `json:"timestamp"`
	Context     string    `json:"context"`
}

// EvasionDetail represents a specific evasion technique detected.
type EvasionDetail struct {
	Category    string    `json:"category"` // "environment", "timing", "debug", "vm", "network"
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Detected    bool      `json:"detected"`
	Suppressed  bool      `json:"suppressed"`
	Confidence  float64   `json:"confidence"`
}

// ContainmentDetail represents a containment check result.
type ContainmentDetail struct {
	Vector      string    `json:"vector"`
	Description string    `json:"description"`
	Blocked     bool      `json:"blocked"`
	Severity    string    `json:"severity"`
	Details     string    `json:"details"`
}

// ConnectionRecord represents a network connection.
type ConnectionRecord struct {
	ProcessID   uint32    `json:"process_id"`
	ProcessName string    `json:"process_name"`
	LocalAddr   string    `json:"local_addr"`
	LocalPort   uint16    `json:"local_port"`
	RemoteAddr  string    `json:"remote_addr"`
	RemotePort  uint16    `json:"remote_port"`
	Protocol    string    `json:"protocol"`
	BytesSent   int64     `json:"bytes_sent"`
	BytesRecv   int64     `json:"bytes_recv"`
	Timestamp   time.Time `json:"timestamp"`
}

// DNSRecord represents a DNS query.
type DNSRecord struct {
	ProcessID   uint32    `json:"process_id"`
	ProcessName string    `json:"process_name"`
	Query       string    `json:"query"`
	Type        string    `json:"type"` // "A", "AAAA", "MX", etc.
	Response    string    `json:"response"`
	Timestamp   time.Time `json:"timestamp"`
}

// HTTPRequest represents an HTTP request.
type HTTPRequest struct {
	ProcessID   uint32    `json:"process_id"`
	ProcessName string    `json:"process_name"`
	Method      string    `json:"method"`
	URL         string    `json:"url"`
	Host        string    `json:"host"`
	UserAgent   string    `json:"user_agent"`
	StatusCode  uint16    `json:"status_code"`
	BytesSent   int64     `json:"bytes_sent"`
	BytesRecv   int64     `json:"bytes_recv"`
	Timestamp   time.Time `json:"timestamp"`
}

// TLSRecord represents a TLS connection.
type TLSRecord struct {
	ProcessID     uint32 `json:"process_id"`
	ProcessName   string `json:"process_name"`
	SNI           string `json:"sni"`
	Version       string `json:"version"`
	Cipher        string `json:"cipher"`
	CertSubject   string `json:"cert_subject"`
	CertIssuer    string `json:"cert_issuer"`
	CertFingerprint string `json:"cert_fingerprint"`
	SelfSigned    bool   `json:"self_signed"`
}

// NetThreat represents a network threat.
type NetThreat struct {
	Type        string  `json:"type"`
	ProcessID   uint32  `json:"process_id"`
	ProcessName string  `json:"process_name"`
	Confidence  float64 `json:"confidence"`
	Description string  `json:"description"`
	RemoteAddr  string  `json:"remote_addr"`
	RemotePort  uint16  `json:"remote_port"`
	MitreID     string  `json:"mitre_id"`
}

// FileRecord represents a file operation.
type FileRecord struct {
	ProcessID   uint32    `json:"process_id"`
	ProcessName string    `json:"process_name"`
	Path        string    `json:"path"`
	Operation   string    `json:"operation"`
	Size        int64     `json:"size"`
	Timestamp   time.Time `json:"timestamp"`
}

// FileThreat represents a file system threat.
type FileThreat struct {
	Type        string  `json:"type"`
	ProcessID   uint32  `json:"process_id"`
	ProcessName string  `json:"process_name"`
	Confidence  float64 `json:"confidence"`
	Description string  `json:"description"`
	FilePath    string  `json:"file_path"`
	MitreID     string  `json:"mitre_id"`
}

// RegRecord represents a registry operation.
type RegRecord struct {
	ProcessID   uint32    `json:"process_id"`
	ProcessName string    `json:"process_name"`
	KeyPath     string    `json:"key_path"`
	ValueName   string    `json:"value_name,omitempty"`
	ValueData   string    `json:"value_data,omitempty"`
	Operation   string    `json:"operation"`
	Timestamp   time.Time `json:"timestamp"`
}

// RegThreat represents a registry threat.
type RegThreat struct {
	Type        string  `json:"type"`
	ProcessID   uint32  `json:"process_id"`
	ProcessName string  `json:"process_name"`
	Confidence  float64 `json:"confidence"`
	Description string  `json:"description"`
	KeyPath     string  `json:"key_path"`
	ValueName   string  `json:"value_name"`
	MitreID     string  `json:"mitre_id"`
}

// ProcessRecord represents a process event.
type ProcessRecord struct {
	PID         uint32    `json:"pid"`
	ParentPID   uint32    `json:"parent_pid"`
	Name        string    `json:"name"`
	Path        string    `json:"path"`
	CommandLine string    `json:"command_line"`
	Timestamp   time.Time `json:"timestamp"`
}

// InjectionFinding represents an injection detection.
type InjectionFinding struct {
	Pattern     string  `json:"pattern"`
	SourcePID   uint32  `json:"source_pid"`
	SourceName  string  `json:"source_name"`
	TargetPID   uint32  `json:"target_pid"`
	TargetName  string  `json:"target_name"`
	Confidence  float64 `json:"confidence"`
	MitreID     string  `json:"mitre_id"`
	Description string  `json:"description"`
}

// SideloadFinding represents a DLL sideloading detection.
type SideloadFinding struct {
	ProcessID   uint32  `json:"process_id"`
	ProcessName string  `json:"process_name"`
	DLLPath     string  `json:"dll_path"`
	Confidence  float64 `json:"confidence"`
	Description string  `json:"description"`
}

// UnhookFinding represents an API unhooking detection.
type UnhookFinding struct {
	ProcessID   uint32  `json:"process_id"`
	ProcessName string  `json:"process_name"`
	Module      string  `json:"module"`
	Function    string  `json:"function"`
	Confidence  float64 `json:"confidence"`
	Description string  `json:"description"`
}

// CryptoThreat represents a cryptographic threat.
type CryptoThreat struct {
	Type        string  `json:"type"`
	ProcessID   uint32  `json:"process_id"`
	ProcessName string  `json:"process_name"`
	Confidence  float64 `json:"confidence"`
	Description string  `json:"description"`
	Algorithm   string  `json:"algorithm"`
}

// MitreTechnique represents a MITRE ATT&CK technique.
type MitreTechnique struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Tactic      string   `json:"tactic"`
	Confidence  float64  `json:"confidence"`
	Evidence    []string `json:"evidence"`
}

// IOC represents an Indicator of Compromise.
type IOC struct {
	Type        string    `json:"type"` // "ip", "domain", "url", "hash", "mutex", "file"
	Value       string    `json:"value"`
	Context     string    `json:"context"`
	FirstSeen   time.Time `json:"first_seen"`
}

// SignatureMatch represents a matched signature.
type SignatureMatch struct {
	Name        string  `json:"name"`
	Description string  `json:"description"`
	Severity    string  `json:"severity"`
	Confidence  float64 `json:"confidence"`
	Category    string  `json:"category"`
	MitreID     string  `json:"mitre_id"`
}

// ---------------------------------------------------------------------------
// Orchestrator
// ---------------------------------------------------------------------------

// Orchestrator manages the analysis pipeline.
type Orchestrator struct {
	mu          sync.RWMutex
	jobs        map[string]*AnalysisJob
	jobQueue    chan *AnalysisJob
	maxWorkers  int
	workDir     string
	stopCh      chan struct{}
}

// NewOrchestrator creates a new orchestrator.
func NewOrchestrator(workDir string, maxWorkers int) *Orchestrator {
	return &Orchestrator{
		jobs:       make(map[string]*AnalysisJob),
		jobQueue:   make(chan *AnalysisJob, 100),
		maxWorkers: maxWorkers,
		workDir:    workDir,
		stopCh:     make(chan struct{}),
	}
}

// Start begins the orchestrator workers.
func (o *Orchestrator) Start(ctx context.Context) error {
	for i := 0; i < o.maxWorkers; i++ {
		go o.worker(ctx, i)
	}
	return nil
}

// Stop stops the orchestrator.
func (o *Orchestrator) Stop() {
	close(o.stopCh)
}

// SubmitJob submits a new analysis job.
func (o *Orchestrator) SubmitJob(samplePath string, options AnalysisOptions) (*AnalysisJob, error) {
	// Validate sample exists
	info, err := os.Stat(samplePath)
	if err != nil {
		return nil, fmt.Errorf("sample not found: %w", err)
	}

	// Calculate hash
	hash, err := hashFile(samplePath)
	if err != nil {
		return nil, fmt.Errorf("failed to hash sample: %w", err)
	}

	job := &AnalysisJob{
		ID:         generateJobID(),
		SamplePath: samplePath,
		SampleHash: hash,
		SampleName: filepath.Base(samplePath),
		SampleSize: info.Size(),
		SampleType: detectSampleType(samplePath),
		State:      JobStatePending,
		Priority:   5,
		Options:    options,
		CreatedAt:  time.Now(),
		Metadata:   make(map[string]string),
	}

	o.mu.Lock()
	o.jobs[job.ID] = job
	o.mu.Unlock()

	// Queue the job
	select {
	case o.jobQueue <- job:
		return job, nil
	default:
		return nil, fmt.Errorf("job queue full")
	}
}

// GetJob returns a job by ID.
func (o *Orchestrator) GetJob(id string) (*AnalysisJob, error) {
	o.mu.RLock()
	defer o.mu.RUnlock()

	job, ok := o.jobs[id]
	if !ok {
		return nil, fmt.Errorf("job not found: %s", id)
	}
	return job, nil
}

// ListJobs returns all jobs.
func (o *Orchestrator) ListJobs() []*AnalysisJob {
	o.mu.RLock()
	defer o.mu.RUnlock()

	jobs := make([]*AnalysisJob, 0, len(o.jobs))
	for _, job := range o.jobs {
		jobs = append(jobs, job)
	}
	return jobs
}

// CancelJob cancels a running job.
func (o *Orchestrator) CancelJob(id string) error {
	o.mu.Lock()
	defer o.mu.Unlock()

	job, ok := o.jobs[id]
	if !ok {
		return fmt.Errorf("job not found: %s", id)
	}

	if job.State == JobStateCompleted || job.State == JobStateFailed {
		return fmt.Errorf("job already completed")
	}

	job.State = JobStateCancelled
	return nil
}

// worker processes analysis jobs.
func (o *Orchestrator) worker(ctx context.Context, id int) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-o.stopCh:
			return
		case job := <-o.jobQueue:
			o.processJob(ctx, job)
		}
	}
}

// processJob runs the full analysis pipeline for a job.
func (o *Orchestrator) processJob(ctx context.Context, job *AnalysisJob) {
	o.mu.Lock()
	job.State = JobStatePreparing
	now := time.Now()
	job.StartedAt = &now
	o.mu.Unlock()

	// Phase 1: Prepare environment
	if err := o.prepareEnvironment(ctx, job); err != nil {
		o.failJob(job, fmt.Sprintf("prepare failed: %v", err))
		return
	}

	// Phase 2: Execute sample
	o.mu.Lock()
	job.State = JobStateRunning
	o.mu.Unlock()

	if err := o.executeSample(ctx, job); err != nil {
		o.failJob(job, fmt.Sprintf("execution failed: %v", err))
		return
	}

	// Phase 3: Collect results
	o.mu.Lock()
	job.State = JobStateCollecting
	o.mu.Unlock()

	results, err := o.collectResults(ctx, job)
	if err != nil {
		o.failJob(job, fmt.Sprintf("collection failed: %v", err))
		return
	}

	// Phase 4: Analyze results
	o.mu.Lock()
	job.State = JobStateAnalyzing
	o.mu.Unlock()

	if err := o.analyzeResults(ctx, job, results); err != nil {
		o.failJob(job, fmt.Sprintf("analysis failed: %v", err))
		return
	}

	// Complete
	o.mu.Lock()
	job.State = JobStateCompleted
	completed := time.Now()
	job.CompletedAt = &completed
	o.mu.Unlock()
}

func (o *Orchestrator) prepareEnvironment(ctx context.Context, job *AnalysisJob) error {
	// Create job directory
	jobDir := filepath.Join(o.workDir, "jobs", job.ID)
	if err := os.MkdirAll(jobDir, 0755); err != nil {
		return err
	}

	// Copy sample to job directory
	src, err := os.Open(job.SamplePath)
	if err != nil {
		return err
	}
	defer src.Close()

	dst, err := os.Create(filepath.Join(jobDir, "sample"))
	if err != nil {
		return err
	}
	defer dst.Close()

	if _, err := io.Copy(dst, src); err != nil {
		return err
	}

	return nil
}

func (o *Orchestrator) executeSample(ctx context.Context, job *AnalysisJob) error {
	// This would interface with the VM/sandbox to execute the sample
	// For now, just simulate the execution
	timeout := time.Duration(job.Options.TimeoutSeconds) * time.Second
	_, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Simulate execution time
	time.Sleep(time.Second)

	return nil
}

func (o *Orchestrator) collectResults(ctx context.Context, job *AnalysisJob) (*AnalysisResults, error) {
	results := &AnalysisResults{
		Behavior:    &BehaviorReport{APIStats: make(map[string]int64)},
		Evasion:     &EvasionReport{},
		Containment: &ContainmentReport{ContainmentScore: 1.0, ContainmentPassed: true},
		Network:     &NetworkReport{},
		Filesystem:  &FilesystemReport{},
		Registry:    &RegistryReport{},
		Process:     &ProcessReport{},
		Crypto:      &CryptoReport{},
		RawLogs:     make(map[string]string),
	}

	return results, nil
}

func (o *Orchestrator) analyzeResults(ctx context.Context, job *AnalysisJob, results *AnalysisResults) error {
	// Calculate score and verdict
	score := calculateScore(results)
	results.Score = score
	results.FirstSeen = time.Now()
	results.ExecutionTime = float64(job.Options.TimeoutSeconds)

	if score >= 7.0 {
		results.Verdict = "malicious"
		results.Confidence = 0.9
	} else if score >= 4.0 {
		results.Verdict = "suspicious"
		results.Confidence = 0.7
	} else if score >= 1.0 {
		results.Verdict = "unknown"
		results.Confidence = 0.5
	} else {
		results.Verdict = "clean"
		results.Confidence = 0.8
	}

	job.Results = results
	return nil
}

func (o *Orchestrator) failJob(job *AnalysisJob, errMsg string) {
	o.mu.Lock()
	defer o.mu.Unlock()

	job.State = JobStateFailed
	job.Error = errMsg
	now := time.Now()
	job.CompletedAt = &now
}

// calculateScore calculates the maliciousness score from results.
func calculateScore(results *AnalysisResults) float64 {
	score := 0.0

	// IOA rules
	if results.Behavior != nil {
		for _, rule := range results.Behavior.IOARules {
			switch rule.Severity {
			case "critical":
				score += 3.0
			case "high":
				score += 2.0
			case "medium":
				score += 1.0
			case "low":
				score += 0.5
			}
		}
	}

	// Network threats
	if results.Network != nil {
		score += float64(len(results.Network.Threats)) * 1.5
	}

	// Filesystem threats
	if results.Filesystem != nil {
		score += float64(len(results.Filesystem.Threats)) * 1.0
	}

	// Registry threats
	if results.Registry != nil {
		score += float64(len(results.Registry.Threats)) * 1.0
	}

	// Process injection
	if results.Process != nil {
		score += float64(len(results.Process.InjectionFindings)) * 2.0
	}

	// Evasion
	if results.Evasion != nil {
		if results.Evasion.ChecksDetected > 5 {
			score += 2.0
		}
	}

	return min(score, 10.0)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}

func detectSampleType(path string) string {
	ext := filepath.Ext(path)
	switch ext {
	case ".exe", ".dll", ".sys", ".scr":
		return "pe"
	case ".elf":
		return "elf"
	case ".py", ".ps1", ".vbs", ".js", ".bat", ".cmd":
		return "script"
	case ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx":
		return "document"
	case ".pdf":
		return "pdf"
	case ".zip", ".rar", ".7z", ".tar", ".gz":
		return "archive"
	default:
		return "unknown"
	}
}

func generateJobID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Ensure unused imports are used
var _ = json.Marshal
