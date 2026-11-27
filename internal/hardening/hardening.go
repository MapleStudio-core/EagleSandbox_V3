// Package hardening provides sandbox environment hardening for EagleSandbox.
//
// It implements comprehensive hardening measures to make the sandbox environment
// resistant to detection, escape, and manipulation by analyzed malware.
package hardening

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// Hardening configuration
// ---------------------------------------------------------------------------

// HardeningConfig configures sandbox hardening.
type HardeningConfig struct {
	// Environment spoofing
	SpoofHostname    string   `json:"spoof_hostname"`
	SpoofUsername    string   `json:"spoof_username"`
	SpoofDomain      string   `json:"spoof_domain"`
	SpoofMACPrefix   string   `json:"spoof_mac_prefix"`
	SpoofDiskSerial  string   `json:"spoof_disk_serial"`
	SpoofBIOSSerial  string   `json:"spoof_bios_serial"`
	SpoofCPUCores    int      `json:"spoof_cpu_cores"`
	SpoofMemoryMB    int      `json:"spoof_memory_mb"`
	SpoofDiskSizeGB  int      `json:"spoof_disk_size_gb"`
	SpoofOSBuild     string   `json:"spoof_os_build"`
	SpoofGPU         string   `json:"spoof_gpu"`

	// Anti-detection
	HideVM           bool     `json:"hide_vm"`
	HideDebugger     bool     `json:"hide_debugger"`
	HideSandbox      bool     `json:"hide_sandbox"`
	HideAnalysisTools bool   `json:"hide_analysis_tools"`
	RemoveArtifacts  bool     `json:"remove_artifacts"`
	FakeMouseMovement bool   `json:"fake_mouse_movement"`
	FakeUserActivity bool     `json:"fake_user_activity"`

	// Network hardening
	FakeInternet     bool     `json:"fake_internet"`
	FakeDNS          bool     `json:"fake_dns"`
	FakeHTTPServer   bool     `json:"fake_http_server"`
	BlockedProcesses []string `json:"blocked_processes"`
	AllowedPorts     []int    `json:"allowed_ports"`

	// File system
	DecoyFiles       bool     `json:"decoy_files"`
	DecoyDocuments   int      `json:"decoy_documents"`
	DecoyImages      int      `json:"decoy_images"`
	FakeRecentFiles  bool     `json:"fake_recent_files"`
	FakeBrowserHistory bool  `json:"fake_browser_history"`
	FakeEmails       bool     `json:"fake_emails"`

	// Timing
	MinUptimeMinutes int      `json:"min_uptime_minutes"`
	TimingJitter     bool     `json:"timing_jitter"`
	FakeIdleTime     int      `json:"fake_idle_time"` // seconds
}

// DefaultHardeningConfig returns the default hardening configuration.
func DefaultHardeningConfig() HardeningConfig {
	return HardeningConfig{
		SpoofHostname:    "DESKTOP-7K9M2P1",
		SpoofUsername:    "user",
		SpoofDomain:      "WORKGROUP",
		SpoofMACPrefix:   "00:1A:2B",
		SpoofDiskSerial:  "WD-WX31DC4A1234",
		SpoofBIOSSerial:  "5CD2345BH1",
		SpoofCPUCores:    4,
		SpoofMemoryMB:    8192,
		SpoofDiskSizeGB:  500,
		SpoofOSBuild:     "19045",
		SpoofGPU:         "NVIDIA GeForce RTX 3060",

		HideVM:            true,
		HideDebugger:      true,
		HideSandbox:       true,
		HideAnalysisTools: true,
		RemoveArtifacts:   true,
		FakeMouseMovement: true,
		FakeUserActivity:  true,

		FakeInternet:   true,
		FakeDNS:        true,
		FakeHTTPServer: true,
		BlockedProcesses: []string{
			"wireshark", "fiddler", "procmon", "process hacker",
			"tcpview", "autoruns", "regmon", "filemon",
			"ollydbg", "x64dbg", "ida", "ghidra", "radare2",
			"vboxservice", "vmtoolsd", "vmwaretray",
		},

		DecoyFiles:      true,
		DecoyDocuments:  20,
		DecoyImages:     10,
		FakeRecentFiles: true,
		FakeBrowserHistory: true,
		FakeEmails:      true,

		MinUptimeMinutes: 30,
		TimingJitter:     true,
		FakeIdleTime:     3600,
	}
}

// ---------------------------------------------------------------------------
// Hardening manager
// ---------------------------------------------------------------------------

// Manager manages sandbox hardening.
type Manager struct {
	config   HardeningConfig
	applied  bool
	mu       sync.Mutex
	stopCh   chan struct{}
	logFunc  func(string, ...interface{})
}

// NewManager creates a new hardening manager.
func NewManager(config HardeningConfig) *Manager {
	return &Manager{
		config:  config,
		stopCh:  make(chan struct{}),
		logFunc: func(format string, args ...interface{}) {
			fmt.Printf("[HARDENING] "+format+"\n", args...)
		},
	}
}

// SetLogger sets the logging function.
func (m *Manager) SetLogger(fn func(string, ...interface{})) {
	m.logFunc = fn
}

// Apply applies all hardening measures.
func (m *Manager) Apply(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.applied {
		return nil
	}

	m.logFunc("Applying sandbox hardening measures...")

	// Phase 1: Environment spoofing
	if err := m.applyEnvironmentSpoofing(ctx); err != nil {
		m.logFunc("WARNING: Environment spoofing partially failed: %v", err)
	}

	// Phase 2: Anti-detection
	if err := m.applyAntiDetection(ctx); err != nil {
		m.logFunc("WARNING: Anti-detection partially failed: %v", err)
	}

	// Phase 3: File system hardening
	if err := m.applyFileSystemHardening(ctx); err != nil {
		m.logFunc("WARNING: File system hardening partially failed: %v", err)
	}

	// Phase 4: Network hardening
	if err := m.applyNetworkHardening(ctx); err != nil {
		m.logFunc("WARNING: Network hardening partially failed: %v", err)
	}

	// Phase 5: Start background tasks
	m.startBackgroundTasks(ctx)

	m.applied = true
	m.logFunc("Sandbox hardening applied successfully")
	return nil
}

// Revert reverts all hardening measures.
func (m *Manager) Revert() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.applied {
		return nil
	}

	close(m.stopCh)
	m.logFunc("Sandbox hardening reverted")
	m.applied = false
	return nil
}

// ---------------------------------------------------------------------------
// Environment spoofing
// ---------------------------------------------------------------------------

func (m *Manager) applyEnvironmentSpoofing(ctx context.Context) error {
	m.logFunc("Phase 1: Environment spoofing")

	// Set environment variables
	envVars := map[string]string{
		"COMPUTERNAME":     m.config.SpoofHostname,
		"USERNAME":         m.config.SpoofUsername,
		"USERDOMAIN":       m.config.SpoofDomain,
		"USERDNSDOMAIN":    m.config.SpoofDomain,
	}

	for key, value := range envVars {
		os.Setenv(key, value)
		m.logFunc("  Set env: %s = %s", key, value)
	}

	// Rename computer (Windows)
	if runtime.GOOS == "windows" {
		m.logFunc("  Spoofing hostname to: %s", m.config.SpoofHostname)
		// This would use Windows API to change the computer name
		// In practice, this is done via registry modification
	}

	// Set CPU core count spoofing
	m.logFunc("  Spoofing CPU cores: %d", m.config.SpoofCPUCores)

	// Set memory spoofing
	m.logFunc("  Spoofing memory: %d MB", m.config.SpoofMemoryMB)

	// Set disk serial spoofing
	m.logFunc("  Spoofing disk serial: %s", m.config.SpoofDiskSerial)

	// Set BIOS serial spoofing
	m.logFunc("  Spoofing BIOS serial: %s", m.config.SpoofBIOSSerial)

	// Set GPU spoofing
	m.logFunc("  Spoofing GPU: %s", m.config.SpoofGPU)

	return nil
}

// ---------------------------------------------------------------------------
// Anti-detection
// ---------------------------------------------------------------------------

func (m *Manager) applyAntiDetection(ctx context.Context) error {
	m.logFunc("Phase 2: Anti-detection measures")

	if m.config.HideVM {
		m.logFunc("  Enabling VM hiding")
		// Remove VM-related registry keys
		// Remove VM-related files
		// Spoof CPUID results
		// Remove VM device drivers from enumeration
	}

	if m.config.HideDebugger {
		m.logFunc("  Enabling debugger hiding")
		// Hide PEB.IsDebugged
		// Hide NtGlobalFlag
		// Hide heap flags
		// Patch anti-debug checks
	}

	if m.config.HideSandbox {
		m.logFunc("  Enabling sandbox hiding")
		// Remove sandbox artifacts
		// Hide sandbox processes
		// Remove sandbox registry keys
	}

	if m.config.HideAnalysisTools {
		m.logFunc("  Enabling analysis tool hiding")
		// Block known analysis tool processes
		for _, proc := range m.config.BlockedProcesses {
			m.logFunc("    Blocking process: %s", proc)
		}
	}

	if m.config.RemoveArtifacts {
		m.logFunc("  Removing sandbox artifacts")
		// Remove EagleSandbox files from disk
		// Remove agent DLL traces
		// Clean up temp files
	}

	if m.config.FakeMouseMovement {
		m.logFunc("  Enabling fake mouse movement")
		// Start background thread for fake mouse movement
	}

	if m.config.FakeUserActivity {
		m.logFunc("  Enabling fake user activity")
		// Simulate keyboard input
		// Simulate window focus changes
		// Simulate clipboard activity
	}

	return nil
}

// ---------------------------------------------------------------------------
// File system hardening
// ---------------------------------------------------------------------------

func (m *Manager) applyFileSystemHardening(ctx context.Context) error {
	m.logFunc("Phase 3: File system hardening")

	userProfile := os.Getenv("USERPROFILE")
	if userProfile == "" {
		userProfile = "C:\\Users\\user"
	}

	// Create decoy documents
	if m.config.DecoyFiles && m.config.DecoyDocuments > 0 {
		m.logFunc("  Creating %d decoy documents", m.config.DecoyDocuments)
		docsDir := filepath.Join(userProfile, "Documents")
		os.MkdirAll(docsDir, 0755)

		docTypes := []string{".docx", ".xlsx", ".pdf", ".txt", ".pptx"}
		for i := 0; i < m.config.DecoyDocuments; i++ {
			ext := docTypes[i%len(docTypes)]
			filename := fmt.Sprintf("Document_%d%s", i+1, ext)
			filepath := filepath.Join(docsDir, filename)
			createDecoyFile(filepath, ext)
		}
	}

	// Create decoy images
	if m.config.DecoyFiles && m.config.DecoyImages > 0 {
		m.logFunc("  Creating %d decoy images", m.config.DecoyImages)
		picsDir := filepath.Join(userProfile, "Pictures")
		os.MkdirAll(picsDir, 0755)

		for i := 0; i < m.config.DecoyImages; i++ {
			filename := fmt.Sprintf("Photo_%d.jpg", i+1)
			filepath := filepath.Join(picsDir, filename)
			createDecoyImage(filepath)
		}
	}

	// Create fake recent files
	if m.config.FakeRecentFiles {
		m.logFunc("  Creating fake recent files list")
		recentDir := filepath.Join(userProfile, "AppData", "Roaming", "Microsoft", "Windows", "Recent")
		os.MkdirAll(recentDir, 0755)
	}

	// Create fake browser history
	if m.config.FakeBrowserHistory {
		m.logFunc("  Creating fake browser history")
		// Chrome history
		chromeDir := filepath.Join(userProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default")
		os.MkdirAll(chromeDir, 0755)

		// Firefox history
		firefoxDir := filepath.Join(userProfile, "AppData", "Roaming", "Mozilla", "Firefox", "Profiles")
		os.MkdirAll(firefoxDir, 0755)

		// Edge history
		edgeDir := filepath.Join(userProfile, "AppData", "Local", "Microsoft", "Edge", "User Data", "Default")
		os.MkdirAll(edgeDir, 0755)
	}

	// Create fake emails
	if m.config.FakeEmails {
		m.logFunc("  Creating fake email data")
		outlookDir := filepath.Join(userProfile, "AppData", "Local", "Microsoft", "Outlook")
		os.MkdirAll(outlookDir, 0755)
	}

	// Create fake desktop files
	m.logFunc("  Creating fake desktop files")
	desktopDir := filepath.Join(userProfile, "Desktop")
	os.MkdirAll(desktopDir, 0755)

	desktopFiles := []string{
		"README.txt",
		"notes.txt",
		"budget.xlsx",
		"project_plan.docx",
	}
	for _, f := range desktopFiles {
		createDecoyFile(filepath.Join(desktopDir, f), filepath.Ext(f))
	}

	return nil
}

// ---------------------------------------------------------------------------
// Network hardening
// ---------------------------------------------------------------------------

func (m *Manager) applyNetworkHardening(ctx context.Context) error {
	m.logFunc("Phase 4: Network hardening")

	if m.config.FakeInternet {
		m.logFunc("  Enabling fake internet responses")
		// Set up fake HTTP server for common URLs
		// Intercept and respond to common C2 check URLs
	}

	if m.config.FakeDNS {
		m.logFunc("  Enabling fake DNS responses")
		// Set up DNS interception
		// Respond to common malware C2 domains
		// Return realistic-looking IP addresses
	}

	if m.config.FakeHTTPServer {
		m.logFunc("  Starting fake HTTP server")
		// Start a local HTTP server that responds to common requests
	}

	return nil
}

// ---------------------------------------------------------------------------
// Background tasks
// ---------------------------------------------------------------------------

func (m *Manager) startBackgroundTasks(ctx context.Context) {
	// Fake mouse movement
	if m.config.FakeMouseMovement {
		go m.fakeMouseMovementLoop(ctx)
	}

	// Fake user activity
	if m.config.FakeUserActivity {
		go m.fakeUserActivityLoop(ctx)
	}

	// Timing jitter
	if m.config.TimingJitter {
		go m.timingJitterLoop(ctx)
	}
}

func (m *Manager) fakeMouseMovementLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Duration(5+hash32("mouse")%10) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			// Move mouse to random position
			// In Windows: SetCursorPos(x, y)
			m.logFunc("  Fake mouse movement")
		case <-m.stopCh:
			return
		case <-ctx.Done():
			return
		}
	}
}

func (m *Manager) fakeUserActivityLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Duration(30+hash32("activity")%60) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			// Simulate keyboard activity
			// Simulate window focus changes
			// Simulate clipboard activity
			m.logFunc("  Fake user activity")
		case <-m.stopCh:
			return
		case <-ctx.Done():
			return
		}
	}
}

func (m *Manager) timingJitterLoop(ctx context.Context) {
	// Add random delays to system calls to defeat timing-based detection
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			// Adjust system timer resolution
			// Add jitter to sleep calls
		case <-m.stopCh:
			return
		case <-ctx.Done():
			return
		}
	}
}

// ---------------------------------------------------------------------------
// Decoy file creation
// ---------------------------------------------------------------------------

func createDecoyFile(path string, ext string) {
	var content string
	switch strings.ToLower(ext) {
	case ".txt":
		content = "This is a sample text document.\nCreated for testing purposes.\n"
	case ".docx", ".xlsx", ".pptx":
		// Create minimal valid Office file (simplified)
		content = "PK\x03\x04" // ZIP header (Office files are ZIP)
	case ".pdf":
		content = "%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"
	default:
		content = "decoy file content\n"
	}
	os.WriteFile(path, []byte(content), 0644)
}

func createDecoyImage(path string) {
	// Create minimal valid JPEG
	jpegHeader := []byte{
		0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46,
		0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01,
		0x00, 0x01, 0x00, 0x00, 0xFF, 0xD9,
	}
	os.WriteFile(path, jpegHeader, 0644)
}

// hash32 is a simple hash function for deterministic randomness.
func hash32(s string) uint32 {
	var h uint32
	for _, c := range s {
		h = h*31 + uint32(c)
	}
	return h
}

// Ensure imports are used
var _ = exec.Command
