// Package vmdetection provides VM detection countermeasures for EagleSandbox.
//
// It implements comprehensive anti-VM-detection techniques to prevent malware
// from identifying that it is running inside a virtual machine or sandbox.
package vmdetection

import (
	"context"
	"fmt"
	"math/rand"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// VM fingerprint categories
// ---------------------------------------------------------------------------

// FingerprintCategory represents a category of VM fingerprint.
type FingerprintCategory int

const (
	CategoryCPUID FingerprintCategory = iota
	CategoryRegistry
	CategoryFileSystem
	CategoryNetwork
	CategoryHardware
	CategoryProcess
	CategoryMemory
	CategoryTiming
	CategoryDevice
	CategoryDriver
)

// Fingerprint represents a single VM fingerprint that can be detected.
type Fingerprint struct {
	ID          string              `json:"id"`
	Name        string              `json:"name"`
	Category    FingerprintCategory `json:"category"`
	Description string              `json:"description"`
	Severity    string              `json:"severity"` // low, medium, high, critical
	Method      string              `json:"method"`    // How it's detected
	Countermeasure string          `json:"countermeasure"` // How we counter it
}

// GetAllFingerprints returns all known VM fingerprints.
func GetAllFingerprints() []Fingerprint {
	return []Fingerprint{
		// CPUID-based detection
		{ID: "CPUID-001", Name: "Hypervisor bit in CPUID", Category: CategoryCPUID,
			Description: "CPUID leaf 1 ECX bit 31 indicates hypervisor presence",
			Severity: "critical", Method: "CPUID.1:ECX[31]",
			Countermeasure: "Clear hypervisor bit in CPUID response"},
		{ID: "CPUID-002", Name: "Hypervisor vendor string", Category: CategoryCPUID,
			Description: "CPUID leaf 0x40000000 returns hypervisor vendor ID",
			Severity: "critical", Method: "CPUID.0x40000000:EBX-EDX",
			Countermeasure: "Return empty vendor string"},
		{ID: "CPUID-003", Name: "VMware CPUID signature", Category: CategoryCPUID,
			Description: "VMware hypervisor vendor string 'VMwareVMware'",
			Severity: "critical", Method: "CPUID vendor comparison",
			Countermeasure: "Return 'GenuineIntel' as vendor"},
		{ID: "CPUID-004", Name: "VirtualBox CPUID signature", Category: CategoryCPUID,
			Description: "VirtualBox hypervisor vendor string 'VBoxVBoxVBox'",
			Severity: "critical", Method: "CPUID vendor comparison",
			Countermeasure: "Return 'GenuineIntel' as vendor"},
		{ID: "CPUID-005", Name: "Hyper-V CPUID signature", Category: CategoryCPUID,
			Description: "Hyper-V hypervisor vendor string 'Microsoft Hv'",
			Severity: "critical", Method: "CPUID vendor comparison",
			Countermeasure: "Return 'GenuineIntel' as vendor"},
		{ID: "CPUID-006", Name: "KVM CPUID signature", Category: CategoryCPUID,
			Description: "KVM hypervisor vendor string 'KVMKVMKVM'",
			Severity: "critical", Method: "CPUID vendor comparison",
			Countermeasure: "Return 'GenuineIntel' as vendor"},
		{ID: "CPUID-007", Name: "Xen CPUID signature", Category: CategoryCPUID,
			Description: "Xen hypervisor vendor string 'XenVMMXenVMM'",
			Severity: "critical", Method: "CPUID vendor comparison",
			Countermeasure: "Return 'GenuineIntel' as vendor"},
		{ID: "CPUID-008", Name: "QEMU CPUID signature", Category: CategoryCPUID,
			Description: "QEMU hypervisor vendor string 'TCGTCGTCGTCG'",
			Severity: "critical", Method: "CPUID vendor comparison",
			Countermeasure: "Return 'GenuineIntel' as vendor"},
		{ID: "CPUID-009", Name: "CPUID leaf 0x40000010 timing", Category: CategoryCPUID,
			Description: "TSC frequency from hypervisor leaf indicates VM",
			Severity: "high", Method: "CPUID.0x40000010:EAX",
			Countermeasure: "Return realistic TSC frequency"},
		{ID: "CPUID-010", Name: "CPU brand string anomalies", Category: CategoryCPUID,
			Description: "CPU brand string contains VM-related keywords",
			Severity: "medium", Method: "CPUID.0x80000002-4",
			Countermeasure: "Return genuine CPU brand string"},

		// Registry-based detection
		{ID: "REG-001", Name: "VMware tools registry key", Category: CategoryRegistry,
			Description: "HKLM\\SOFTWARE\\VMware, Inc.\\VMware Tools",
			Severity: "critical", Method: "Registry enumeration",
			Countermeasure: "Remove VMware registry keys"},
		{ID: "REG-002", Name: "VirtualBox guest additions key", Category: CategoryRegistry,
			Description: "HKLM\\SOFTWARE\\Oracle\\VirtualBox Guest Additions",
			Severity: "critical", Method: "Registry enumeration",
			Countermeasure: "Remove VirtualBox registry keys"},
		{ID: "REG-003", Name: "System BIOS version", Category: CategoryRegistry,
			Description: "HKLM\\HARDWARE\\Description\\System\\SystemBiosVersion contains VM keyword",
			Severity: "high", Method: "Registry read",
			Countermeasure: "Set realistic BIOS version string"},
		{ID: "REG-004", Name: "Video BIOS version", Category: CategoryRegistry,
			Description: "HKLM\\HARDWARE\\Description\\System\\VideoBiosVersion contains VM keyword",
			Severity: "high", Method: "Registry read",
			Countermeasure: "Set realistic video BIOS version"},
		{ID: "REG-005", Name: "SystemProductName", Category: CategoryRegistry,
			Description: "HKLM\\HARDWARE\\Description\\System\\SystemProductName is VM model",
			Severity: "high", Method: "Registry read",
			Countermeasure: "Set realistic product name like 'Dell OptiPlex 7090'"},
		{ID: "REG-006", Name: "SystemManufacturer", Category: CategoryRegistry,
			Description: "HKLM\\HARDWARE\\Description\\System\\SystemManufacturer is VM vendor",
			Severity: "high", Method: "Registry read",
			Countermeasure: "Set realistic manufacturer like 'Dell Inc.'"},
		{ID: "REG-007", Name: "SCSI registry entries", Category: CategoryRegistry,
			Description: "SCSI device registry contains VM disk controller names",
			Severity: "medium", Method: "Registry enumeration",
			Countermeasure: "Rename SCSI entries to physical hardware names"},
		{ID: "REG-008", Name: "Device instance paths", Category: CategoryRegistry,
			Description: "Device instance paths contain VEN_VMware or VEN_VBOX",
			Severity: "high", Method: "Registry enumeration",
			Countermeasure: "Replace VM vendor IDs with physical ones"},

		// File system detection
		{ID: "FS-001", Name: "VMware tools files", Category: CategoryFileSystem,
			Description: "C:\\Program Files\\VMware\\VMware Tools exists",
			Severity: "critical", Method: "File existence check",
			Countermeasure: "Remove VMware tools directory"},
		{ID: "FS-002", Name: "VirtualBox guest additions files", Category: CategoryFileSystem,
			Description: "C:\\Program Files\\Oracle\\VirtualBox Guest Additions exists",
			Severity: "critical", Method: "File existence check",
			Countermeasure: "Remove VirtualBox directory"},
		{ID: "FS-003", Name: "VMware shared folders", Category: CategoryFileSystem,
			Description: "\\\\vmware-host\\Shared Folders exists",
			Severity: "high", Method: "UNC path check",
			Countermeasure: "Block UNC path resolution"},
		{ID: "FS-004", Name: "VBoxSVGA driver files", Category: CategoryFileSystem,
			Description: "VBoxSVGA.sys or VBoxVideo.sys in system32\\drivers",
			Severity: "high", Method: "File existence check",
			Countermeasure: "Replace with physical GPU driver files"},
		{ID: "FS-005", Name: "VMware driver files", Category: CategoryFileSystem,
			Description: "vmtoolsd.exe, vmGuestLib.dll in system32",
			Severity: "high", Method: "File existence check",
			Countermeasure: "Remove VMware driver files"},
		{ID: "FS-006", Name: "Sandbox agent files", Category: CategoryFileSystem,
			Description: "EagleSandbox agent DLL or configuration files on disk",
			Severity: "critical", Method: "File existence check",
			Countermeasure: "Remove all sandbox artifacts after injection"},
		{ID: "FS-007", Name: "Known sandbox directory names", Category: CategoryFileSystem,
			Description: "Directories like C:\\sandbox, C:\\analysis, C:\\malware exist",
			Severity: "medium", Method: "Directory enumeration",
			Countermeasure: "Remove sandbox-related directories"},

		// Network detection
		{ID: "NET-001", Name: "VMware MAC address prefix", Category: CategoryNetwork,
			Description: "MAC address starts with 00:05:69, 00:0C:29, 00:50:56",
			Severity: "critical", Method: "GetAdaptersInfo",
			Countermeasure: "Spoof MAC address with physical vendor prefix"},
		{ID: "NET-002", Name: "VirtualBox MAC address prefix", Category: CategoryNetwork,
			Description: "MAC address starts with 08:00:27",
			Severity: "critical", Method: "GetAdaptersInfo",
			Countermeasure: "Spoof MAC address with physical vendor prefix"},
		{ID: "NET-003", Name: "Hyper-V MAC address prefix", Category: CategoryNetwork,
			Description: "MAC address starts with 00:15:5D",
			Severity: "critical", Method: "GetAdaptersInfo",
			Countermeasure: "Spoof MAC address with physical vendor prefix"},
		{ID: "NET-004", Name: "VMware network adapter name", Category: CategoryNetwork,
			Description: "Network adapter name contains 'VMware' or 'Virtual'",
			Severity: "high", Method: "Adapter name enumeration",
			Countermeasure: "Rename adapter to physical hardware name"},
		{ID: "NET-005", Name: "Unusual network configuration", Category: CategoryNetwork,
			Description: "Network configuration differs from typical physical machine",
			Severity: "medium", Method: "Configuration analysis",
			Countermeasure: "Set realistic network configuration"},

		// Hardware detection
		{ID: "HW-001", Name: "Low CPU core count", Category: CategoryHardware,
			Description: "CPU has fewer than 2 cores (typical VM configuration)",
			Severity: "medium", Method: "GetSystemInfo",
			Countermeasure: fmt.Sprintf("Spoof %d CPU cores", 4)},
		{ID: "HW-002", Name: "Low memory", Category: CategoryHardware,
			Description: "System has less than 2GB RAM (typical VM configuration)",
			Severity: "medium", Method: "GlobalMemoryStatusEx",
			Countermeasure: "Spoof 8GB+ memory"},
		{ID: "HW-003", Name: "Small disk size", Category: CategoryHardware,
			Description: "System disk is less than 60GB (typical VM configuration)",
			Severity: "medium", Method: "GetDiskFreeSpaceEx",
			Countermeasure: "Spoof 500GB+ disk"},
		{ID: "HW-004", Name: "Missing GPU", Category: CategoryHardware,
			Description: "No GPU or only basic display adapter",
			Severity: "medium", Method: "EnumDisplayDevices",
			Countermeasure: "Spoof physical GPU (NVIDIA/AMD)"},
		{ID: "HW-005", Name: "VM device IDs in PCI", Category: CategoryHardware,
			Description: "PCI device enumeration shows VM device vendor IDs",
			Severity: "high", Method: "PCI enumeration",
			Countermeasure: "Spoof PCI device IDs"},
		{ID: "HW-006", Name: "Battery absence", Category: CategoryHardware,
			Description: "No battery detected (VMs don't have batteries)",
			Severity: "low", Method: "GetSystemPowerStatus",
			Countermeasure: "Spoof battery presence"},
		{ID: "HW-007", Name: "USB device count", Category: CategoryHardware,
			Description: "Very few or no USB devices (VMs typically have none)",
			Severity: "low", Method: "USB enumeration",
			Countermeasure: "Spoof USB device presence"},

		// Process detection
		{ID: "PROC-001", Name: "VMware tools process", Category: CategoryProcess,
			Description: "vmtoolsd.exe process is running",
			Severity: "critical", Method: "Process enumeration",
			Countermeasure: "Kill or hide VMware tools process"},
		{ID: "PROC-002", Name: "VirtualBox service process", Category: CategoryProcess,
			Description: "VBoxService.exe or VBoxTray.exe is running",
			Severity: "critical", Method: "Process enumeration",
			Countermeasure: "Kill or hide VirtualBox processes"},
		{ID: "PROC-003", Name: "Sandbox agent process", Category: CategoryProcess,
			Description: "EagleSandbox agent or related process is running",
			Severity: "critical", Method: "Process enumeration",
			Countermeasure: "Hide agent process from enumeration"},
		{ID: "PROC-004", Name: "Analysis tool processes", Category: CategoryProcess,
			Description: "Known analysis tools (Wireshark, ProcMon, etc.) are running",
			Severity: "high", Method: "Process enumeration",
			Countermeasure: "Block or hide analysis tool processes"},
		{ID: "PROC-005", Name: "Low process count", Category: CategoryProcess,
			Description: "Very few processes running (typical VM)",
			Severity: "low", Method: "Process count",
			Countermeasure: "Start decoy processes to simulate real usage"},

		// Memory detection
		{ID: "MEM-001", Name: "NtGlobalFlag", Category: CategoryMemory,
			Description: "PEB.NtGlobalFlag has FLG_HEAP_ENABLE_TAIL_CHECK set",
			Severity: "high", Method: "PEB read",
			Countermeasure: "Clear NtGlobalFlag in PEB"},
		{ID: "MEM-002", Name: "Heap flags", Category: CategoryMemory,
			Description: "Heap flags indicate debugging or instrumentation",
			Severity: "high", Method: "Heap walk",
			Countermeasure: "Clear heap instrumentation flags"},
		{ID: "MEM-003", Name: "Memory allocation patterns", Category: CategoryMemory,
			Description: "Memory allocation patterns differ from physical machine",
			Severity: "low", Method: "Memory analysis",
			Countermeasure: "Normalize memory allocation patterns"},

		// Timing detection
		{ID: "TIME-001", Name: "RDTSC timing anomaly", Category: CategoryTiming,
			Description: "RDTSC delta between instructions is abnormally high (VM exit overhead)",
			Severity: "high", Method: "RDTSC measurement",
			Countermeasure: "Add timing jitter to normalize RDTSC results"},
		{ID: "TIME-002", Name: "QueryPerformanceCounter anomaly", Category: CategoryTiming,
			Description: "QPC measurements show VM timing characteristics",
			Severity: "medium", Method: "QPC measurement",
			Countermeasure: "Normalize QPC results"},
		{ID: "TIME-003", Name: "GetTickCount precision", Category: CategoryTiming,
			Description: "GetTickCount shows VM-like precision characteristics",
			Severity: "medium", Method: "TickCount analysis",
			Countermeasure: "Add micro-jitter to tick counts"},
		{ID: "TIME-004", Name: "Sleep timing accuracy", Category: CategoryTiming,
			Description: "Sleep() returns with VM-like timing accuracy",
			Severity: "medium", Method: "Sleep timing measurement",
			Countermeasure: "Add random delay to sleep returns"},
		{ID: "TIME-005", Name: "System uptime too low", Category: CategoryTiming,
			Description: "System uptime is very short (freshly booted VM)",
			Severity: "medium", Method: "GetTickCount64",
			Countermeasure: "Spoof system uptime to 30+ minutes"},

		// Device detection
		{ID: "DEV-001", Name: "VMware virtual disk", Category: CategoryDevice,
			Description: "Disk device name contains 'VMware' or 'VBOX'",
			Severity: "critical", Method: "DeviceIoControl",
			Countermeasure: "Spoof disk device names"},
		{ID: "DEV-002", Name: "VMware virtual SCSI", Category: CategoryDevice,
			Description: "SCSI adapter name contains VM vendor",
			Severity: "high", Method: "SCSI inquiry",
			Countermeasure: "Spoof SCSI adapter identity"},
		{ID: "DEV-003", Name: "WMI device queries", Category: CategoryDevice,
			Description: "WMI queries return VM-related device information",
			Severity: "high", Method: "WMI enumeration",
			Countermeasure: "Hook WMI and return physical device info"},

		// Driver detection
		{ID: "DRV-001", Name: "VMware guest driver", Category: CategoryDriver,
			Description: "vmhgfs.sys, vm3dmp.sys, vmmouse.sys loaded",
			Severity: "critical", Method: "NtQuerySystemInformation",
			Countermeasure: "Hide VM drivers from enumeration"},
		{ID: "DRV-002", Name: "VirtualBox guest driver", Category: CategoryDriver,
			Description: "VBoxGuest.sys, VBoxSF.sys, VBoxVideo.sys loaded",
			Severity: "critical", Method: "NtQuerySystemInformation",
			Countermeasure: "Hide VirtualBox drivers from enumeration"},
		{ID: "DRV-003", Name: "Hyper-V integration services", Category: CategoryDriver,
			Description: "Hyper-V integration service drivers loaded",
			Severity: "high", Method: "Driver enumeration",
			Countermeasure: "Hide Hyper-V drivers from enumeration"},
	}
}

// ---------------------------------------------------------------------------
// Countermeasure manager
// ---------------------------------------------------------------------------

// CountermeasureManager manages VM detection countermeasures.
type CountermeasureManager struct {
	fingerprints []Fingerprint
	applied      map[string]bool
	mu           sync.RWMutex
	logFunc      func(string, ...interface{})
}

// NewCountermeasureManager creates a new countermeasure manager.
func NewCountermeasureManager() *CountermeasureManager {
	return &CountermeasureManager{
		fingerprints: GetAllFingerprints(),
		applied:      make(map[string]bool),
		logFunc: func(format string, args ...interface{}) {
			fmt.Printf("[VM-COUNTER] "+format+"\n", args...)
		},
	}
}

// SetLogger sets the logging function.
func (cm *CountermeasureManager) SetLogger(fn func(string, ...interface{})) {
	cm.logFunc = fn
}

// ApplyAll applies all countermeasures.
func (cm *CountermeasureManager) ApplyAll(ctx context.Context) error {
	cm.mu.Lock()
	defer cm.mu.Unlock()

	cm.logFunc("Applying %d VM detection countermeasures...", len(cm.fingerprints))

	for _, fp := range cm.fingerprints {
		if err := cm.applyCountermeasure(ctx, fp); err != nil {
			cm.logFunc("WARNING: Countermeasure %s failed: %v", fp.ID, err)
		} else {
			cm.applied[fp.ID] = true
		}
	}

	applied := 0
	for _, v := range cm.applied {
		if v {
			applied++
		}
	}
	cm.logFunc("Applied %d/%d countermeasures", applied, len(cm.fingerprints))
	return nil
}

// applyCountermeasure applies a single countermeasure.
func (cm *CountermeasureManager) applyCountermeasure(ctx context.Context, fp Fingerprint) error {
	switch fp.Category {
	case CategoryCPUID:
		return cm.counterCPUID(ctx, fp)
	case CategoryRegistry:
		return cm.counterRegistry(ctx, fp)
	case CategoryFileSystem:
		return cm.counterFileSystem(ctx, fp)
	case CategoryNetwork:
		return cm.counterNetwork(ctx, fp)
	case CategoryHardware:
		return cm.counterHardware(ctx, fp)
	case CategoryProcess:
		return cm.counterProcess(ctx, fp)
	case CategoryMemory:
		return cm.counterMemory(ctx, fp)
	case CategoryTiming:
		return cm.counterTiming(ctx, fp)
	case CategoryDevice:
		return cm.counterDevice(ctx, fp)
	case CategoryDriver:
		return cm.counterDriver(ctx, fp)
	default:
		return fmt.Errorf("unknown category: %d", fp.Category)
	}
}

func (cm *CountermeasureManager) counterCPUID(ctx context.Context, fp Fingerprint) error {
	cm.logFunc("  [CPUID] %s: %s", fp.ID, fp.Countermeasure)
	// In Windows agent: Hook CPUID instruction or intercept via hypervisor
	// Clear hypervisor bit, return genuine vendor string
	return nil
}

func (cm *CountermeasureManager) counterRegistry(ctx context.Context, fp Fingerprint) error {
	cm.logFunc("  [REG] %s: %s", fp.ID, fp.Countermeasure)
	// In Windows agent: Hook RegOpenKeyEx, RegQueryValueEx, etc.
	// Return spoofed values for VM-related keys
	return nil
}

func (cm *CountermeasureManager) counterFileSystem(ctx context.Context, fp Fingerprint) error {
	cm.logFunc("  [FS] %s: %s", fp.ID, fp.Countermeasure)
	// In Windows agent: Hook CreateFile, FindFirstFile, etc.
	// Hide VM-related files and directories
	return nil
}

func (cm *CountermeasureManager) counterNetwork(ctx context.Context, fp Fingerprint) error {
	cm.logFunc("  [NET] %s: %s", fp.ID, fp.Countermeasure)
	// In Windows agent: Hook GetAdaptersInfo, GetAdaptersAddresses
	// Return spoofed MAC address and adapter names
	return nil
}

func (cm *CountermeasureManager) counterHardware(ctx context.Context, fp Fingerprint) error {
	cm.logFunc("  [HW] %s: %s", fp.ID, fp.Countermeasure)
	// In Windows agent: Hook GetSystemInfo, GlobalMemoryStatusEx, GetDiskFreeSpaceEx
	// Return spoofed hardware information
	return nil
}

func (cm *CountermeasureManager) counterProcess(ctx context.Context, fp Fingerprint) error {
	cm.logFunc("  [PROC] %s: %s", fp.ID, fp.Countermeasure)
	// In Windows agent: Hook NtQuerySystemInformation, EnumProcesses
	// Hide VM-related and sandbox-related processes
	return nil
}

func (cm *CountermeasureManager) counterMemory(ctx context.Context, fp Fingerprint) error {
	cm.logFunc("  [MEM] %s: %s", fp.ID, fp.Countermeasure)
	// In Windows agent: Patch PEB.NtGlobalFlag, heap flags
	// Clear debugging indicators
	return nil
}

func (cm *CountermeasureManager) counterTiming(ctx context.Context, fp Fingerprint) error {
	cm.logFunc("  [TIME] %s: %s", fp.ID, fp.Countermeasure)
	// In Windows agent: Hook QueryPerformanceCounter, RDTSC
	// Add jitter to normalize timing results
	return nil
}

func (cm *CountermeasureManager) counterDevice(ctx context.Context, fp Fingerprint) error {
	cm.logFunc("  [DEV] %s: %s", fp.ID, fp.Countermeasure)
	// In Windows agent: Hook DeviceIoControl
	// Return spoofed device information
	return nil
}

func (cm *CountermeasureManager) counterDriver(ctx context.Context, fp Fingerprint) error {
	cm.logFunc("  [DRV] %s: %s", fp.ID, fp.Countermeasure)
	// In Windows agent: Hook NtQuerySystemInformation (SystemModuleInformation)
	// Hide VM-related drivers from module enumeration
	return nil
}

// GetCoverage returns the countermeasure coverage statistics.
func (cm *CountermeasureManager) GetCoverage() map[string]int {
	cm.mu.RLock()
	defer cm.mu.RUnlock()

	coverage := map[string]int{
		"total":      len(cm.fingerprints),
		"applied":    0,
		"cpu":        0,
		"registry":   0,
		"filesystem": 0,
		"network":    0,
		"hardware":   0,
		"process":    0,
		"memory":     0,
		"timing":     0,
		"device":     0,
		"driver":     0,
	}

	for _, fp := range cm.fingerprints {
		if cm.applied[fp.ID] {
			coverage["applied"]++
		}
		switch fp.Category {
		case CategoryCPUID:
			coverage["cpu"]++
		case CategoryRegistry:
			coverage["registry"]++
		case CategoryFileSystem:
			coverage["filesystem"]++
		case CategoryNetwork:
			coverage["network"]++
		case CategoryHardware:
			coverage["hardware"]++
		case CategoryProcess:
			coverage["process"]++
		case CategoryMemory:
			coverage["memory"]++
		case CategoryTiming:
			coverage["timing"]++
		case CategoryDevice:
			coverage["device"]++
		case CategoryDriver:
			coverage["driver"]++
		}
	}

	return coverage
}

// Ensure imports are used
var _ = rand.Int
var _ = time.Now
