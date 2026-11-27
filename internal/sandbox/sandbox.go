// Package sandbox provides sandbox environment hardening and anti-detection
// countermeasures for the EagleSandbox control plane.
//
// It manages VM environment configuration, artifact placement, timing
// manipulation, and hardware fingerprint normalization to make the sandbox
// indistinguishable from a real Windows workstation.
package sandbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// Environment profile
// ---------------------------------------------------------------------------

// EnvironmentProfile defines the complete fake environment for the sandbox.
type EnvironmentProfile struct {
	// Computer identity
	ComputerName string `json:"computer_name"`
	UserName     string `json:"user_name"`
	DomainName   string `json:"domain_name"`

	// Hardware
	CPUName       string `json:"cpu_name"`
	CPUCores      int    `json:"cpu_cores"`
	CPUFreqMHz    int    `json:"cpu_freq_mhz"`
	RAMSizeMB     int    `json:"ram_size_mb"`
	GPUName       string `json:"gpu_name"`
	DiskSizeGB    int    `json:"disk_size_gb"`
	DiskModel     string `json:"disk_model"`
	MACAddress    string `json:"mac_address"`
	SerialNumber  string `json:"serial_number"`
	BIOSVendor    string `json:"bios_vendor"`
	BIOSVersion   string `json:"bios_version"`
	Motherboard   string `json:"motherboard"`

	// Network
	IPAddress     string `json:"ip_address"`
	SubnetMask    string `json:"subnet_mask"`
	Gateway       string `json:"gateway"`
	DNSServer     string `json:"dns_server"`
	Hostname      string `json:"hostname"`

	// OS
	OSVersion     string `json:"os_version"`
	OSBuild       string `json:"os_build"`
	InstallDate   string `json:"install_date"`
	LastBoot      string `json:"last_boot"`
	Timezone      string `json:"timezone"`
	Locale        string `json:"locale"`
	ProductKey    string `json:"product_key"`

	// Software
	InstalledApps []InstalledApp `json:"installed_apps"`
	RecentFiles   []RecentFile   `json:"recent_files"`
	BrowserHist   []BrowserEntry `json:"browser_history"`
}

// InstalledApp represents a pre-installed application.
type InstalledApp struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Publisher   string `json:"publisher"`
	InstallDate string `json:"install_date"`
	Size        int64  `json:"size"`
}

// RecentFile represents a recently accessed file.
type RecentFile struct {
	Path       string    `json:"path"`
	LastAccess time.Time `json:"last_access"`
	Size       int64     `json:"size"`
}

// BrowserEntry represents a browser history entry.
type BrowserEntry struct {
	URL       string    `json:"url"`
	Title     string    `json:"title"`
	VisitTime time.Time `json:"visit_time"`
}

// ---------------------------------------------------------------------------
// Sandbox hardening configuration
// ---------------------------------------------------------------------------

// HardeningConfig configures sandbox hardening measures.
type HardeningConfig struct {
	// Environment
	ProfileTemplate   string `json:"profile_template"`   // "home_user", "office", "developer"
	CustomProfile     *EnvironmentProfile `json:"custom_profile,omitempty"`

	// Anti-detection
	HideVMFingerprints bool `json:"hide_vm_fingerprints"`
	NormalizeTiming    bool `json:"normalize_timing"`
	FakeMouseActivity  bool `json:"fake_mouse_activity"`
	FakeNetworkTraffic bool `json:"fake_network_traffic"`
	SeedArtifacts      bool `json:"seed_artifacts"`

	// Timing
	MinUptimeMinutes   int `json:"min_uptime_minutes"`
	MaxAnalysisSeconds int `json:"max_analysis_seconds"`

	// Resource limits
	MaxMemoryMB        int `json:"max_memory_mb"`
	MaxDiskGB          int `json:"max_disk_gb"`
	MaxNetworkMB       int `json:"max_network_mb"`
}

// DefaultHardeningConfig returns a default hardening configuration.
func DefaultHardeningConfig() HardeningConfig {
	return HardeningConfig{
		ProfileTemplate:    "home_user",
		HideVMFingerprints: true,
		NormalizeTiming:    true,
		FakeMouseActivity:  true,
		FakeNetworkTraffic: true,
		SeedArtifacts:      true,
		MinUptimeMinutes:   5,
		MaxAnalysisSeconds: 300,
		MaxMemoryMB:        4096,
		MaxDiskGB:          80,
		MaxNetworkMB:       500,
	}
}

// ---------------------------------------------------------------------------
// Sandbox hardening engine
// ---------------------------------------------------------------------------

// HardeningEngine manages sandbox environment hardening.
type HardeningEngine struct {
	config  HardeningConfig
	profile *EnvironmentProfile
	mu      sync.RWMutex
}

// NewHardeningEngine creates a new hardening engine.
func NewHardeningEngine(config HardeningConfig) *HardeningEngine {
	return &HardeningEngine{
		config: config,
	}
}

// GenerateProfile generates a randomized environment profile.
func (h *HardeningEngine) GenerateProfile() (*EnvironmentProfile, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.config.CustomProfile != nil {
		h.profile = h.config.CustomProfile
		return h.profile, nil
	}

	profile := &EnvironmentProfile{}

	// Generate computer identity
	profile.ComputerName = randomComputerName()
	profile.UserName = randomUserName()
	profile.DomainName = "WORKGROUP"
	profile.Hostname = profile.ComputerName

	// Generate hardware
	profile.CPUName = randomCPUName()
	profile.CPUCores = randomInt(4, 16)
	profile.CPUCores = profile.CPUCores - (profile.CPUCores % 2) // Even number
	profile.CPUCores = max(profile.CPUCores, 4)
	profile.CPUCores = min(profile.CPUCores, 16)
	profile.CPUFreqMHz = randomInt(2400, 4800)
	profile.RAMSizeMB = randomChoice([]int{4096, 8192, 16384, 32768})
	profile.GPUName = randomGPUName()
	profile.DiskSizeGB = randomChoice([]int{256, 512, 1024, 2048})
	profile.DiskModel = randomDiskModel()
	profile.MACAddress = randomMAC()
	profile.SerialNumber = randomSerial()
	profile.BIOSVendor = "American Megatrends Inc."
	profile.BIOSVersion = fmt.Sprintf("F%d.%d", randomInt(1, 9), randomInt(0, 9))
	profile.Motherboard = randomMotherboard()

	// Generate network
	profile.IPAddress = fmt.Sprintf("192.168.1.%d", randomInt(100, 200))
	profile.SubnetMask = "255.255.255.0"
	profile.Gateway = "192.168.1.1"
	profile.DNSServer = "192.168.1.1"

	// Generate OS info
	profile.OSVersion = "Microsoft Windows 10 Pro"
	profile.OSBuild = "19045.3803"
	profile.InstallDate = randomPastDate(365, 730).Format("2006-01-02")
	profile.LastBoot = time.Now().Add(-time.Duration(randomInt(1, 72)) * time.Hour).
		Format("2006-01-02T15:04:05")
	profile.Timezone = "Eastern Standard Time"
	profile.Locale = "en-US"

	// Generate installed applications
	profile.InstalledApps = generateInstalledApps()

	// Generate recent files
	profile.RecentFiles = generateRecentFiles()

	// Generate browser history
	profile.BrowserHist = generateBrowserHistory()

	h.profile = profile
	return profile, nil
}

// GetProfile returns the current environment profile.
func (h *HardeningEngine) GetProfile() *EnvironmentProfile {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.profile
}

// ---------------------------------------------------------------------------
// Anti-detection measures
// ---------------------------------------------------------------------------

// VMFingerprintHider provides countermeasures against VM detection.
type VMFingerprintHider struct {
	profile *EnvironmentProfile
}

// NewVMFingerprintHider creates a new VM fingerprint hider.
func NewVMFingerprintHider(profile *EnvironmentProfile) *VMFingerprintHider {
	return &VMFingerprintHider{profile: profile}
}

// VMFingerprint represents a detectable VM artifact.
type VMFingerprint struct {
	Category    string `json:"category"`    // "registry", "file", "process", "hardware", "timing"
	Name        string `json:"name"`
	Description string `json:"description"`
	Detection   string `json:"detection"`   // How malware detects this
	Countermeasure string `json:"countermeasure"`
}

// GetKnownFingerprints returns all known VM fingerprints that need hiding.
func (v *VMFingerprintHider) GetKnownFingerprints() []VMFingerprint {
	return []VMFingerprint{
		// Registry fingerprints
		{Category: "registry", Name: "VMware Tools",
			Description: "VMware tools registry key",
			Detection:   "HKLM\\SOFTWARE\\VMware, Inc.\\VMware Tools",
			Countermeasure: "Delete key, redirect to fake path"},
		{Category: "registry", Name: "VirtualBox Guest Additions",
			Description: "VirtualBox guest additions registry key",
			Detection:   "HKLM\\SOFTWARE\\Oracle\\VirtualBox Guest Additions",
			Countermeasure: "Delete key"},
		{Category: "registry", Name: "QEMU Guest Agent",
			Description: "QEMU guest agent service",
			Detection:   "HKLM\\SYSTEM\\CurrentControlSet\\Services\\qemu-ga",
			Countermeasure: "Delete key"},
		{Category: "registry", Name: "Hyper-V Integration",
			Description: "Hyper-V integration services",
			Detection:   "HKLM\\SOFTWARE\\Microsoft\\Virtual Machine\\Guest",
			Countermeasure: "Delete key"},
		{Category: "registry", Name: "Sandboxie",
			Description: "Sandboxie detection key",
			Detection:   "HKLM\\SYSTEM\\CurrentControlSet\\Services\\SbieDrv",
			Countermeasure: "Delete key"},
		{Category: "registry", Name: "Cuckoo Monitor",
			Description: "Cuckoo monitor driver",
			Detection:   "HKLM\\SYSTEM\\CurrentControlSet\\Services\\cuckoomon",
			Countermeasure: "Delete key"},

		// File fingerprints
		{Category: "file", Name: "VMware Tools Files",
			Description: "VMware tools executables",
			Detection:   "C:\\Program Files\\VMware\\VMware Tools\\",
			Countermeasure: "Remove directory, create fake"},
		{Category: "file", Name: "VirtualBox Files",
			Description: "VirtualBox guest additions",
			Detection:   "C:\\Program Files\\Oracle\\VirtualBox Guest Additions\\",
			Countermeasure: "Remove directory"},
		{Category: "file", Name: "VBoxDrivers",
			Description: "VirtualBox driver files",
			Detection:   "C:\\Windows\\System32\\drivers\\VBox*.sys",
			Countermeasure: "Remove/rename driver files"},
		{Category: "file", Name: "VMwareDrivers",
			Description: "VMware driver files",
			Detection:   "C:\\Windows\\System32\\drivers\\vm*.sys",
			Countermeasure: "Remove/rename driver files"},
		{Category: "file", Name: "SandboxieDLL",
			Description: "Sandboxie injected DLL",
			Detection:   "C:\\Windows\\System32\\SbieDll.dll",
			Countermeasure: "Remove DLL"},
		{Category: "file", Name: "QEMU GA",
			Description: "QEMU guest agent executable",
			Detection:   "C:\\Program Files\\QEMU\\qemu-ga.exe",
			Countermeasure: "Remove executable"},

		// Process fingerprints
		{Category: "process", Name: "VMwareTray",
			Description: "VMware tray process",
			Detection:   "vmtoolsd.exe, vmwaretray.exe",
			Countermeasure: "Kill process"},
		{Category: "process", Name: "VBoxService",
			Description: "VirtualBox service process",
			Detection:   "VBoxService.exe, VBoxTray.exe",
			Countermeasure: "Kill process"},
		{Category: "process", Name: "QEMU GA Process",
			Description: "QEMU guest agent process",
			Detection:   "qemu-ga.exe",
			Countermeasure: "Kill process"},
		{Category: "process", Name: "Sandboxie Service",
			Description: "Sandboxie service process",
			Detection:   "SbieSvc.exe",
			Countermeasure: "Kill process"},
		{Category: "process", Name: "Wireshark",
			Description: "Network analysis tool",
			Detection:   "Wireshark.exe",
			Countermeasure: "Kill process, rename"},
		{Category: "process", Name: "Procmon",
			Description: "Process Monitor tool",
			Detection:   "procmon.exe, procexp.exe",
			Countermeasure: "Kill process, rename"},

		// Hardware fingerprints
		{Category: "hardware", Name: "VMware MAC Prefix",
			Description: "VMware OUI MAC address prefix",
			Detection:   "MAC starts with 00:0C:29, 00:50:56",
			Countermeasure: "Spoof MAC to real vendor prefix"},
		{Category: "hardware", Name: "VBox MAC Prefix",
			Description: "VirtualBox OUI MAC address prefix",
			Detection:   "MAC starts with 08:00:27",
			Countermeasure: "Spoof MAC to real vendor prefix"},
		{Category: "hardware", Name: "VMware BIOS",
			Description: "VMware BIOS serial number",
			Detection:   "BIOS contains 'VMware'",
			Countermeasure: "Spoof BIOS strings"},
		{Category: "hardware", Name: "VBox BIOS",
			Description: "VirtualBox BIOS serial",
			Detection:   "BIOS serial contains 'VirtualBox'",
			Countermeasure: "Spoof BIOS strings"},
		{Category: "hardware", Name: "VMware SCSI",
			Description: "VMware SCSI disk identifier",
			Detection:   "Disk model contains 'VMware'",
			Countermeasure: "Spoof disk model"},
		{Category: "hardware", Name: "VBox Disk",
			Description: "VirtualBox disk identifier",
			Detection:   "Disk model contains 'VBOX'",
			Countermeasure: "Spoof disk model"},
		{Category: "hardware", Name: "CPUID Hypervisor",
			Description: "CPUID hypervisor present bit",
			Detection:   "CPUID leaf 1, ECX bit 31",
			Countermeasure: "Mask CPUID hypervisor bit"},
		{Category: "hardware", Name: "CPUID Vendor",
			Description: "CPUID hypervisor vendor",
			Detection:   "CPUID leaf 0x40000000",
			Countermeasure: "Spoof vendor string"},

		// Timing fingerprints
		{Category: "timing", Name: "RDTSC Timing",
			Description: "RDTSC timing anomaly detection",
			Detection:   "RDTSC delta > threshold between instructions",
			Countermeasure: "Normalize RDTSC deltas"},
		{Category: "timing", Name: "QueryPerformanceCounter",
			Description: "QPC timing anomaly",
			Detection:   "QPC delta inconsistent with wall clock",
			Countermeasure: "Synchronize QPC with real time"},
		{Category: "timing", Name: "GetTickCount Fast",
			Description: "Tick count advances too fast",
			Detection:   "GetTickCount advances faster than real time",
			Countermeasure: "Normalize tick count progression"},
		{Category: "timing", Name: "Sleep Timing",
			Description: "Sleep duration anomaly",
			Detection:   "Sleep(1000) takes significantly different time",
			Countermeasure: "Accurate sleep implementation"},
		{Category: "timing", Name: "Mouse Activity",
			Description: "No mouse/keyboard activity",
			Detection:   "No input events since boot",
			Countermeasure: "Generate fake input events"},
		{Category: "timing", Name: "Uptime Too Short",
			Description: "System uptime too short",
			Detection:   "GetTickCount64 < threshold",
			Countermeasure: "Fake uptime via kernel hook"},
	}
}

// ---------------------------------------------------------------------------
// Artifact seeder
// ---------------------------------------------------------------------------

// ArtifactSeeder populates the sandbox with realistic artifacts.
type ArtifactSeeder struct {
	profile *EnvironmentProfile
}

// NewArtifactSeeder creates a new artifact seeder.
func NewArtifactSeeder(profile *EnvironmentProfile) *ArtifactSeeder {
	return &ArtifactSeeder{profile: profile}
}

// SeedDocumentArtifacts creates realistic document files.
func (a *ArtifactSeeder) SeedDocumentArtifacts(basePath string) error {
	documents := []struct {
		name    string
		content string
	}{
		{"resume.docx", "Microsoft Word document placeholder"},
		{"budget_2024.xlsx", "Microsoft Excel spreadsheet placeholder"},
		{"meeting_notes.txt", "Meeting notes from last week's standup"},
		{"project_plan.pdf", "Project plan document placeholder"},
		{"presentation.pptx", "Quarterly review presentation"},
		{"todo_list.txt", "TODO:\n1. Review code\n2. Submit report\n3. Team meeting"},
		{"passwords.txt", "Old password notes (DO NOT USE)"},
		{"readme.md", "# My Project\nThis is a sample project."},
	}

	for _, doc := range documents {
		path := filepath.Join(basePath, "Documents", doc.name)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(doc.content), 0644); err != nil {
			return err
		}
	}

	return nil
}

// SeedDesktopArtifacts creates realistic desktop shortcuts and files.
func (a *ArtifactSeeder) SeedDesktopArtifacts(basePath string) error {
	shortcuts := []string{
		"Google Chrome.lnk",
		"Microsoft Edge.lnk",
		"File Explorer.lnk",
		"Recycle Bin.lnk",
		"Notepad.lnk",
	}

	desktop := filepath.Join(basePath, "Desktop")
	if err := os.MkdirAll(desktop, 0755); err != nil {
		return err
	}

	for _, sc := range shortcuts {
		path := filepath.Join(desktop, sc)
		if err := os.WriteFile(path, []byte("shortcut"), 0644); err != nil {
			return err
		}
	}

	return nil
}

// SeedBrowserArtifacts creates realistic browser data.
func (a *ArtifactSeeder) SeedBrowserArtifacts(basePath string) error {
	// Create fake browser history, cookies, and cache
	browserDir := filepath.Join(basePath, "AppData", "Local", "Google", "Chrome", "User Data", "Default")
	if err := os.MkdirAll(browserDir, 0755); err != nil {
		return err
	}

	// Fake history
	history := "url,title,visit_count,last_visit_time\n"
	for _, entry := range a.profile.BrowserHist {
		history += fmt.Sprintf("%s,%s,1,%d\n", entry.URL, entry.Title,
			entry.VisitTime.Unix())
	}

	return os.WriteFile(filepath.Join(browserDir, "History"),
		[]byte(history), 0644)
}

// ---------------------------------------------------------------------------
// Random generators
// ---------------------------------------------------------------------------

func randomComputerName() string {
	prefixes := []string{"DESKTOP", "LAPTOP", "WIN"}
	return fmt.Sprintf("%s-%s", prefixes[randomInt(0, len(prefixes)-1)],
		randomHex(7))
}

func randomUserName() string {
	names := []string{"John", "Jane", "Mike", "Sarah", "David", "Emily",
		"Chris", "Lisa", "Tom", "Anna", "Alex", "Maria"}
	return names[randomInt(0, len(names)-1)]
}

func randomCPUName() string {
	cpus := []string{
		"Intel(R) Core(TM) i7-10700K CPU @ 3.80GHz",
		"Intel(R) Core(TM) i5-12400F CPU @ 2.50GHz",
		"Intel(R) Core(TM) i9-12900K CPU @ 3.20GHz",
		"AMD Ryzen 7 5800X 8-Core Processor",
		"AMD Ryzen 5 5600X 6-Core Processor",
		"Intel(R) Core(TM) i7-11700 CPU @ 2.50GHz",
		"AMD Ryzen 9 5900X 12-Core Processor",
	}
	return cpus[randomInt(0, len(cpus)-1)]
}

func randomGPUName() string {
	gpus := []string{
		"NVIDIA GeForce RTX 3060",
		"NVIDIA GeForce RTX 3070",
		"NVIDIA GeForce GTX 1660 SUPER",
		"AMD Radeon RX 6700 XT",
		"Intel(R) UHD Graphics 630",
		"NVIDIA GeForce RTX 3080",
		"AMD Radeon RX 580",
	}
	return gpus[randomInt(0, len(gpus)-1)]
}

func randomDiskModel() string {
	disks := []string{
		"Samsung SSD 970 EVO Plus 1TB",
		"WD Blue SN570 1TB",
		"Seagate Barracuda 2TB",
		"Kingston A2000 500GB",
		"Crucial MX500 1TB",
		"Samsung SSD 860 EVO 500GB",
	}
	return disks[randomInt(0, len(disks)-1)]
}

func randomMotherboard() string {
	boards := []string{
		"ASUS PRIME Z590-P",
		"MSI MAG B550 TOMAHAWK",
		"Gigabyte B560M AORUS PRO",
		"ASRock B550 Steel Legend",
		"ASUS TUF GAMING B550-PLUS",
	}
	return boards[randomInt(0, len(boards)-1)]
}

func randomMAC() string {
	// Use real vendor OUI prefixes
	prefixes := []string{
		"d8:cb:8a", // Apple
		"00:1a:2b", // Ayecom
		"3c:22:fb", // Apple
		"b4:2e:99", // ASUS
		"00:15:17", // Intel
		"e8:6a:64", // LCFC
	}
	prefix := prefixes[randomInt(0, len(prefixes)-1)]
	suffix := make([]byte, 3)
	rand.Read(suffix)
	return fmt.Sprintf("%s:%s", prefix, hex.EncodeToString(suffix))
}

func randomSerial() string {
	return strings.ToUpper(randomHex(12))
}

func randomHex(n int) string {
	b := make([]byte, n/2+1)
	rand.Read(b)
	return hex.EncodeToString(b)[:n]
}

func randomInt(min, max int) int {
	n, _ := rand.Int(rand.Reader, big.NewInt(int64(max-min+1)))
	return int(n.Int64()) + min
}

func randomChoice[T any](items []T) T {
	return items[randomInt(0, len(items)-1)]
}

func randomPastDate(minDays, maxDays int) time.Time {
	days := randomInt(minDays, maxDays)
	return time.Now().Add(-time.Duration(days) * 24 * time.Hour)
}

func generateInstalledApps() []InstalledApp {
	apps := []InstalledApp{
		{Name: "Microsoft Office Professional Plus 2019", Version: "16.0.10396.20023", Publisher: "Microsoft Corporation"},
		{Name: "Google Chrome", Version: "120.0.6099.130", Publisher: "Google LLC"},
		{Name: "Mozilla Firefox", Version: "121.0", Publisher: "Mozilla"},
		{Name: "7-Zip", Version: "23.01", Publisher: "Igor Pavlov"},
		{Name: "Notepad++", Version: "8.6.2", Publisher: "Don Ho"},
		{Name: "VLC media player", Version: "3.0.20", Publisher: "VideoLAN"},
		{Name: "WinRAR", Version: "6.24", Publisher: "Alexander Roshal"},
		{Name: "Adobe Acrobat Reader DC", Version: "23.008.20475", Publisher: "Adobe Systems"},
		{Name: "Microsoft Visual C++ 2019 Redistributable", Version: "14.29.30133", Publisher: "Microsoft Corporation"},
		{Name: "Python 3.11", Version: "3.11.7", Publisher: "Python Software Foundation"},
		{Name: "Node.js", Version: "20.10.0", Publisher: "Node.js Foundation"},
		{Name: "Git", Version: "2.43.0", Publisher: "The Git Development Community"},
	}

	// Set random install dates
	for i := range apps {
		apps[i].InstallDate = randomPastDate(180, 730).Format("20060102")
		apps[i].Size = int64(randomInt(10, 500)) * 1024 * 1024
	}

	return apps
}

func generateRecentFiles() []RecentFile {
	files := []RecentFile{
		{Path: "C:\\Users\\%USER%\\Documents\\resume.docx"},
		{Path: "C:\\Users\\%USER%\\Documents\\budget_2024.xlsx"},
		{Path: "C:\\Users\\%USER%\\Desktop\\project_plan.pdf"},
		{Path: "C:\\Users\\%USER%\\Downloads\\setup.exe"},
		{Path: "C:\\Users\\%USER%\\Documents\\meeting_notes.txt"},
		{Path: "C:\\Users\\%USER%\\Pictures\\vacation_photo.jpg"},
		{Path: "C:\\Users\\%USER%\\Documents\\presentation.pptx"},
	}

	for i := range files {
		files[i].LastAccess = randomPastDate(1, 30)
		files[i].Size = int64(randomInt(1024, 10*1024*1024))
	}

	return files
}

func generateBrowserHistory() []BrowserEntry {
	entries := []BrowserEntry{
		{URL: "https://www.google.com/", Title: "Google"},
		{URL: "https://www.youtube.com/", Title: "YouTube"},
		{URL: "https://github.com/", Title: "GitHub"},
		{URL: "https://stackoverflow.com/", Title: "Stack Overflow"},
		{URL: "https://www.reddit.com/", Title: "Reddit"},
		{URL: "https://news.ycombinator.com/", Title: "Hacker News"},
		{URL: "https://en.wikipedia.org/", Title: "Wikipedia"},
		{URL: "https://www.amazon.com/", Title: "Amazon.com"},
		{URL: "https://mail.google.com/", Title: "Gmail"},
		{URL: "https://docs.google.com/", Title: "Google Docs"},
	}

	for i := range entries {
		entries[i].VisitTime = randomPastDate(1, 30)
	}

	return entries
}

// Ensure unused imports are used
var _ = context.Background
var _ = net.IPv4
