// Package config provides comprehensive configuration management for EagleSandbox.
//
// It supports loading configuration from files, environment variables, and
// command-line flags, with validation, defaults, and hot-reload capabilities.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// Main configuration structure
// ---------------------------------------------------------------------------

// Config is the top-level configuration.
type Config struct {
	// General
	General    GeneralConfig    `json:"general"`
	Server     ServerConfig     `json:"server"`
	Sandbox    SandboxConfig    `json:"sandbox"`
	Analysis   AnalysisConfig   `json:"analysis"`
	Containment ContainmentConfig `json:"containment"`
	Evasion    EvasionConfig    `json:"evasion"`
	Agent      AgentConfig      `json:"agent"`
	Network    NetworkConfig    `json:"network"`
	Storage    StorageConfig    `json:"storage"`
	Logging    LoggingConfig    `json:"logging"`
	Security   SecurityConfig   `json:"security"`
	ThreatIntel ThreatIntelConfig `json:"threat_intel"`
}

// GeneralConfig contains general settings.
type GeneralConfig struct {
	DataDir     string `json:"data_dir"`
	TempDir     string `json:"temp_dir"`
	LogDir      string `json:"log_dir"`
	SamplesDir  string `json:"samples_dir"`
	ReportsDir  string `json:"reports_dir"`
	MaxWorkers  int    `json:"max_workers"`
	Debug       bool   `json:"debug"`
	Environment string `json:"environment"` // "development", "staging", "production"
}

// ServerConfig contains API server settings.
type ServerConfig struct {
	Host         string        `json:"host"`
	Port         int           `json:"port"`
	APIKey       string        `json:"api_key"`
	MaxUploadMB  int           `json:"max_upload_mb"`
	ReadTimeout  time.Duration `json:"read_timeout"`
	WriteTimeout time.Duration `json:"write_timeout"`
	TLSEnabled   bool          `json:"tls_enabled"`
	TLSCertFile  string        `json:"tls_cert_file"`
	TLSKeyFile   string        `json:"tls_key_file"`
	CORSOrigins  []string      `json:"cors_origins"`
	RateLimit    int           `json:"rate_limit"` // requests per second
}

// SandboxConfig contains sandbox environment settings.
type SandboxConfig struct {
	VMType          string        `json:"vm_type"` // "qemu", "virtualbox", "vmware"
	VMSnapshot      string        `json:"vm_snapshot"`
	VMMemoryMB      int           `json:"vm_memory_mb"`
	VMCPUs          int           `json:"vm_cpus"`
	VMNetwork       string        `json:"vm_network"` // "nat", "bridge", "hostonly"
	VMImage         string        `json:"vm_image"`
	VMTimeout       time.Duration `json:"vm_timeout"`
	VMStartTimeout  time.Duration `json:"vm_start_timeout"`
	RevertOnStart   bool          `json:"revert_on_start"`
	MaxInstances    int           `json:"max_instances"`
	AgentPath       string        `json:"agent_path"`
	AgentTimeout    time.Duration `json:"agent_timeout"`
}

// AnalysisConfig contains analysis settings.
type AnalysisConfig struct {
	DefaultTimeout   time.Duration `json:"default_timeout"`
	MaxTimeout       time.Duration `json:"max_timeout"`
	MaxFileSizeMB    int           `json:"max_file_size_mb"`
	MaxConcurrent    int           `json:"max_concurrent"`
	EnableNetwork    bool          `json:"enable_network"`
	EnableScreenshots bool         `json:"enable_screenshots"`
	ScreenshotInterval time.Duration `json:"screenshot_interval"`
	EnableMemoryDump bool          `json:"enable_memory_dump"`
	EnablePCAP       bool          `json:"enable_pcap"`
	EnableSyscalls   bool          `json:"enable_syscalls"`
	RetentionDays    int           `json:"retention_days"`
}

// ContainmentConfig contains containment settings.
type ContainmentConfig struct {
	Enabled            bool     `json:"enabled"`
	BlockNetwork       bool     `json:"block_network"`
	BlockDNS           bool     `json:"block_dns"`
	BlockRegistry      bool     `json:"block_registry"`
	BlockFileWrite     bool     `json:"block_file_write"`
	BlockProcessCreate bool     `json:"block_process_create"`
	BlockServiceCreate bool     `json:"block_service_create"`
	BlockDriverLoad    bool     `json:"block_driver_load"`
	BlockPrivEscalation bool   `json:"block_priv_escalation"`
	AllowedPaths       []string `json:"allowed_paths"`
	AllowedIPs         []string `json:"allowed_ips"`
	AllowedPorts       []int    `json:"allowed_ports"`
	EscapeVectors      int      `json:"escape_vectors"` // Number of vectors to check
}

// EvasionConfig contains anti-evasion settings.
type EvasionConfig struct {
	Enabled          bool     `json:"enabled"`
	SpoofHostname    string   `json:"spoof_hostname"`
	SpoofUsername    string   `json:"spoof_username"`
	SpoofMAC         string   `json:"spoof_mac"`
	SpoofDiskSerial  string   `json:"spoof_disk_serial"`
	SpoofCPUCores    int      `json:"spoof_cpu_cores"`
	SpoofMemoryMB    int      `json:"spoof_memory_mb"`
	SpoofOSVersion   string   `json:"spoof_os_version"`
	HideVM           bool     `json:"hide_vm"`
	HideDebugger     bool     `json:"hide_debugger"`
	HideSandbox      bool     `json:"hide_sandbox"`
	TimingThreshold  float64  `json:"timing_threshold"`
	Rules            []string `json:"rules"` // Rule file paths
}

// AgentConfig contains agent settings.
type AgentConfig struct {
	Version          string        `json:"version"`
	Path             string        `json:"path"`
	Timeout          time.Duration `json:"timeout"`
	HeartbeatInterval time.Duration `json:"heartbeat_interval"`
	MaxEvents        int           `json:"max_events"`
	BufferSize       int           `json:"buffer_size"`
	Encryption       bool          `json:"encryption"`
	Compression      bool          `json:"compression"`
	Modules          AgentModules  `json:"modules"`
}

// AgentModules configures which agent modules are enabled.
type AgentModules struct {
	Hooks          bool `json:"hooks"`
	Spoof          bool `json:"spoof"`
	Contain        bool `json:"contain"`
	AntiDebug      bool `json:"anti_debug"`
	Guard          bool `json:"guard"`
	CryptoMonitor  bool `json:"crypto_monitor"`
	ProcessMonitor bool `json:"process_monitor"`
	NetMonitor     bool `json:"net_monitor"`
	FileMonitor    bool `json:"file_monitor"`
	RegistryMonitor bool `json:"registry_monitor"`
}

// NetworkConfig contains network analysis settings.
type NetworkConfig struct {
	Enabled        bool     `json:"enabled"`
	CapturePCAP    bool     `json:"capture_pcap"`
	PCAPDir        string   `json:"pcap_dir"`
	DNSIntercept   bool     `json:"dns_intercept"`
	HTTPInspect    bool     `json:"http_inspect"`
	TLSDecrypt     bool     `json:"tls_decrypt"`
	BlockedDomains []string `json:"blocked_domains"`
	AllowedDomains []string `json:"allowed_domains"`
	ProxyEnabled   bool     `json:"proxy_enabled"`
	ProxyPort      int      `json:"proxy_port"`
}

// StorageConfig contains storage settings.
type StorageConfig struct {
	Type            string        `json:"type"` // "local", "s3", "gcs"
	LocalPath       string        `json:"local_path"`
	MaxSizeGB       int           `json:"max_size_gb"`
	CleanupEnabled  bool          `json:"cleanup_enabled"`
	CleanupInterval time.Duration `json:"cleanup_interval"`
	Compression     bool          `json:"compression"`
	Encryption      bool          `json:"encryption"`
}

// LoggingConfig contains logging settings.
type LoggingConfig struct {
	Level      string `json:"level"` // "debug", "info", "warn", "error"
	Format     string `json:"format"` // "json", "text"
	Output     string `json:"output"` // "stdout", "file", "both"
	FilePath   string `json:"file_path"`
	MaxSizeMB  int    `json:"max_size_mb"`
	MaxBackups int    `json:"max_backups"`
	MaxAgeDays int    `json:"max_age_days"`
}

// SecurityConfig contains security settings.
type SecurityConfig struct {
	APIKeyRotation   time.Duration `json:"api_key_rotation"`
	SessionTimeout   time.Duration `json:"session_timeout"`
	MaxLoginAttempts int           `json:"max_login_attempts"`
	LockoutDuration  time.Duration `json:"lockout_duration"`
	AuditLog         bool          `json:"audit_log"`
	EncryptionKey    string        `json:"encryption_key"`
	TLSMinVersion    string        `json:"tls_min_version"`
}

// ThreatIntelConfig contains threat intelligence settings.
type ThreatIntelConfig struct {
	Enabled    bool          `json:"enabled"`
	Sources    []IntelSource `json:"sources"`
	CacheTTL   time.Duration `json:"cache_ttl"`
	AutoQuery  bool          `json:"auto_query"`
	MinScore   float64       `json:"min_score"`
}

// IntelSource configures a threat intelligence source.
type IntelSource struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	APIKey  string `json:"api_key"`
	BaseURL string `json:"base_url"`
	Enabled bool   `json:"enabled"`
}

// ---------------------------------------------------------------------------
// Configuration manager
// ---------------------------------------------------------------------------

// Manager manages configuration loading, validation, and hot-reload.
type Manager struct {
	config     *Config
	mu         sync.RWMutex
	watchers   []func(*Config)
	configPath string
	stopCh     chan struct{}
}

// NewManager creates a new configuration manager.
func NewManager() *Manager {
	return &Manager{
		config: DefaultConfig(),
		stopCh: make(chan struct{}),
	}
}

// DefaultConfig returns the default configuration.
func DefaultConfig() *Config {
	return &Config{
		General: GeneralConfig{
			DataDir:     "/var/lib/eaglesandbox",
			TempDir:     "/tmp/eaglesandbox",
			LogDir:      "/var/log/eaglesandbox",
			SamplesDir:  "/var/lib/eaglesandbox/samples",
			ReportsDir:  "/var/lib/eaglesandbox/reports",
			MaxWorkers:  4,
			Debug:       false,
			Environment: "production",
		},
		Server: ServerConfig{
			Host:         "0.0.0.0",
			Port:         8080,
			MaxUploadMB:  256,
			ReadTimeout:  30 * time.Second,
			WriteTimeout: 120 * time.Second,
			CORSOrigins:  []string{"*"},
			RateLimit:    10,
		},
		Sandbox: SandboxConfig{
			VMType:         "qemu",
			VMMemoryMB:     2048,
			VMCPUs:         2,
			VMNetwork:      "nat",
			VMTimeout:      300 * time.Second,
			VMStartTimeout: 60 * time.Second,
			RevertOnStart:  true,
			MaxInstances:   4,
			AgentTimeout:   30 * time.Second,
		},
		Analysis: AnalysisConfig{
			DefaultTimeout:     120 * time.Second,
			MaxTimeout:         600 * time.Second,
			MaxFileSizeMB:      256,
			MaxConcurrent:      4,
			EnableNetwork:      true,
			EnableScreenshots:  true,
			ScreenshotInterval: 5 * time.Second,
			EnablePCAP:         true,
			RetentionDays:      30,
		},
		Containment: ContainmentConfig{
			Enabled:             true,
			BlockNetwork:        false,
			BlockDNS:            false,
			BlockRegistry:       false,
			BlockFileWrite:      false,
			BlockProcessCreate:  false,
			BlockServiceCreate:  true,
			BlockDriverLoad:     true,
			BlockPrivEscalation: true,
			EscapeVectors:       52,
		},
		Evasion: EvasionConfig{
			Enabled:         true,
			SpoofHostname:   "DESKTOP-WORKSTATION",
			SpoofUsername:   "user",
			SpoofCPUCores:   4,
			SpoofMemoryMB:   8192,
			HideVM:          true,
			HideDebugger:    true,
			HideSandbox:     true,
			TimingThreshold: 0.5,
		},
		Agent: AgentConfig{
			Version:           "3.0.0",
			Timeout:           30 * time.Second,
			HeartbeatInterval: 5 * time.Second,
			MaxEvents:         100000,
			BufferSize:        65536,
			Encryption:        true,
			Compression:       true,
			Modules: AgentModules{
				Hooks:           true,
				Spoof:           true,
				Contain:         true,
				AntiDebug:       true,
				Guard:           true,
				CryptoMonitor:   true,
				ProcessMonitor:  true,
				NetMonitor:      true,
				FileMonitor:     true,
				RegistryMonitor: true,
			},
		},
		Network: NetworkConfig{
			Enabled:      true,
			CapturePCAP:  true,
			DNSIntercept: true,
			HTTPInspect:  true,
			ProxyEnabled: true,
			ProxyPort:    8081,
		},
		Storage: StorageConfig{
			Type:            "local",
			LocalPath:       "/var/lib/eaglesandbox/storage",
			MaxSizeGB:       100,
			CleanupEnabled:  true,
			CleanupInterval: 24 * time.Hour,
			Compression:     true,
		},
		Logging: LoggingConfig{
			Level:      "info",
			Format:     "json",
			Output:     "both",
			FilePath:   "/var/log/eaglesandbox/eaglesandbox.log",
			MaxSizeMB:  100,
			MaxBackups: 5,
			MaxAgeDays: 30,
		},
		Security: SecurityConfig{
			APIKeyRotation:   30 * 24 * time.Hour,
			SessionTimeout:   24 * time.Hour,
			MaxLoginAttempts: 5,
			LockoutDuration:  15 * time.Minute,
			AuditLog:         true,
			TLSMinVersion:    "1.2",
		},
		ThreatIntel: ThreatIntelConfig{
			Enabled:  true,
			CacheTTL: 15 * time.Minute,
			AutoQuery: true,
			MinScore: 0.3,
		},
	}
}

// Load loads configuration from a file.
func (m *Manager) Load(path string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read config file: %w", err)
	}

	config := DefaultConfig()
	if err := json.Unmarshal(data, config); err != nil {
		return fmt.Errorf("failed to parse config file: %w", err)
	}

	// Apply environment variable overrides
	m.applyEnvOverrides(config)

	// Validate
	if err := m.validate(config); err != nil {
		return fmt.Errorf("config validation failed: %w", err)
	}

	m.config = config
	m.configPath = path

	return nil
}

// LoadFromEnv loads configuration from environment variables.
func (m *Manager) LoadFromEnv() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.applyEnvOverrides(m.config)
	return m.validate(m.config)
}

// Get returns the current configuration.
func (m *Manager) Get() *Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.config
}

// Update updates the configuration.
func (m *Manager) Update(config *Config) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := m.validate(config); err != nil {
		return err
	}

	m.config = config

	// Notify watchers
	for _, w := range m.watchers {
		w(config)
	}

	return nil
}

// Watch registers a configuration change watcher.
func (m *Manager) Watch(fn func(*Config)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.watchers = append(m.watchers, fn)
}

// Save saves the current configuration to a file.
func (m *Manager) Save(path string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()

	data, err := json.MarshalIndent(m.config, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}

	return os.WriteFile(path, data, 0644)
}

// StartWatch starts watching the config file for changes.
func (m *Manager) StartWatch() {
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()

		var lastMod time.Time
		if info, err := os.Stat(m.configPath); err == nil {
			lastMod = info.ModTime()
		}

		for {
			select {
			case <-ticker.C:
				info, err := os.Stat(m.configPath)
				if err != nil {
					continue
				}
				if info.ModTime().After(lastMod) {
					lastMod = info.ModTime()
					m.Load(m.configPath)
				}
			case <-m.stopCh:
				return
			}
		}
	}()
}

// StopWatch stops watching the config file.
func (m *Manager) StopWatch() {
	close(m.stopCh)
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

func (m *Manager) validate(config *Config) error {
	var errors []string

	// General
	if config.General.MaxWorkers < 1 {
		errors = append(errors, "general.max_workers must be >= 1")
	}

	// Server
	if config.Server.Port < 1 || config.Server.Port > 65535 {
		errors = append(errors, "server.port must be between 1 and 65535")
	}
	if config.Server.MaxUploadMB < 1 {
		errors = append(errors, "server.max_upload_mb must be >= 1")
	}

	// Sandbox
	if config.Sandbox.VMMemoryMB < 256 {
		errors = append(errors, "sandbox.vm_memory_mb must be >= 256")
	}
	if config.Sandbox.VMCPUs < 1 {
		errors = append(errors, "sandbox.vm_cpus must be >= 1")
	}
	if config.Sandbox.MaxInstances < 1 {
		errors = append(errors, "sandbox.max_instances must be >= 1")
	}

	// Analysis
	if config.Analysis.MaxFileSizeMB < 1 {
		errors = append(errors, "analysis.max_file_size_mb must be >= 1")
	}
	if config.Analysis.MaxConcurrent < 1 {
		errors = append(errors, "analysis.max_concurrent must be >= 1")
	}

	// Logging
	validLevels := map[string]bool{"debug": true, "info": true, "warn": true, "error": true}
	if !validLevels[config.Logging.Level] {
		errors = append(errors, "logging.level must be one of: debug, info, warn, error")
	}

	if len(errors) > 0 {
		return fmt.Errorf("validation errors: %s", strings.Join(errors, "; "))
	}

	return nil
}

// ---------------------------------------------------------------------------
// Environment variable overrides
// ---------------------------------------------------------------------------

func (m *Manager) applyEnvOverrides(config *Config) {
	envMap := map[string]*string{
		"EAGLE_DATA_DIR":      &config.General.DataDir,
		"EAGLE_TEMP_DIR":      &config.General.TempDir,
		"EAGLE_LOG_DIR":       &config.General.LogDir,
		"EAGLE_SAMPLES_DIR":   &config.General.SamplesDir,
		"EAGLE_REPORTS_DIR":   &config.General.ReportsDir,
		"EAGLE_SERVER_HOST":   &config.Server.Host,
		"EAGLE_API_KEY":       &config.Server.APIKey,
		"EAGLE_VM_TYPE":       &config.Sandbox.VMType,
		"EAGLE_VM_IMAGE":      &config.Sandbox.VMImage,
		"EAGLE_VM_SNAPSHOT":   &config.Sandbox.VMSnapshot,
		"EAGLE_AGENT_PATH":    &config.Sandbox.AgentPath,
		"EAGLE_LOG_LEVEL":     &config.Logging.Level,
		"EAGLE_LOG_FORMAT":    &config.Logging.Format,
		"EAGLE_STORAGE_TYPE":  &config.Storage.Type,
		"EAGLE_STORAGE_PATH":  &config.Storage.LocalPath,
		"EAGLE_ENV":           &config.General.Environment,
		"EAGLE_SPOOF_HOSTNAME": &config.Evasion.SpoofHostname,
		"EAGLE_SPOOF_USERNAME": &config.Evasion.SpoofUsername,
		"EAGLE_ENCRYPTION_KEY": &config.Security.EncryptionKey,
	}

	for envKey, ptr := range envMap {
		if val := os.Getenv(envKey); val != "" {
			*ptr = val
		}
	}

	// Integer overrides
	intMap := map[string]*int{
		"EAGLE_MAX_WORKERS":    &config.General.MaxWorkers,
		"EAGLE_SERVER_PORT":    &config.Server.Port,
		"EAGLE_MAX_UPLOAD_MB":  &config.Server.MaxUploadMB,
		"EAGLE_VM_MEMORY_MB":   &config.Sandbox.VMMemoryMB,
		"EAGLE_VM_CPUS":        &config.Sandbox.VMCPUs,
		"EAGLE_MAX_INSTANCES":  &config.Sandbox.MaxInstances,
		"EAGLE_MAX_CONCURRENT": &config.Analysis.MaxConcurrent,
		"EAGLE_PROXY_PORT":     &config.Network.ProxyPort,
		"EAGLE_RATE_LIMIT":     &config.Server.RateLimit,
	}

	for envKey, ptr := range intMap {
		if val := os.Getenv(envKey); val != "" {
			if n, err := strconv.Atoi(val); err == nil {
				*ptr = n
			}
		}
	}

	// Boolean overrides
	boolMap := map[string]*bool{
		"EAGLE_DEBUG":            &config.General.Debug,
		"EAGLE_TLS_ENABLED":      &config.Server.TLSEnabled,
		"EAGLE_CONTAIN_ENABLED":  &config.Containment.Enabled,
		"EAGLE_EVASION_ENABLED":  &config.Evasion.Enabled,
		"EAGLE_HIDE_VM":          &config.Evasion.HideVM,
		"EAGLE_HIDE_DEBUGGER":    &config.Evasion.HideDebugger,
		"EAGLE_NETWORK_ENABLED":  &config.Network.Enabled,
		"EAGLE_PCAP_ENABLED":     &config.Network.CapturePCAP,
		"EAGLE_AGENT_ENCRYPTION": &config.Agent.Encryption,
		"EAGLE_STORAGE_COMPRESS": &config.Storage.Compression,
		"EAGLE_AUDIT_LOG":        &config.Security.AuditLog,
		"EAGLE_THREAT_INTEL":     &config.ThreatIntel.Enabled,
	}

	for envKey, ptr := range boolMap {
		if val := os.Getenv(envKey); val != "" {
			*ptr = strings.ToLower(val) == "true" || val == "1"
		}
	}
}

// ---------------------------------------------------------------------------
// Utility functions
// ---------------------------------------------------------------------------

// Validate validates a configuration struct using reflection.
func Validate(config interface{}) error {
	v := reflect.ValueOf(config)
	if v.Kind() == reflect.Ptr {
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return fmt.Errorf("expected struct, got %s", v.Kind())
	}

	t := v.Type()
	for i := 0; i < v.NumField(); i++ {
		field := t.Field(i)
		value := v.Field(i)

		// Check required fields
		if tag := field.Tag.Get("required"); tag == "true" {
			if value.IsZero() {
				return fmt.Errorf("field %s is required", field.Name)
			}
		}

		// Recursively validate nested structs
		if value.Kind() == reflect.Struct {
			if err := Validate(value.Addr().Interface()); err != nil {
				return fmt.Errorf("%s: %w", field.Name, err)
			}
		}
	}

	return nil
}

// Merge merges two configurations, with override taking precedence.
func Merge(base, override *Config) *Config {
	result := *base

	// Merge non-zero fields from override
	mergeStruct(reflect.ValueOf(&result).Elem(), reflect.ValueOf(override).Elem())

	return &result
}

func mergeStruct(base, override reflect.Value) {
	for i := 0; i < base.NumField(); i++ {
		baseField := base.Field(i)
		overrideField := override.Field(i)

		if !overrideField.IsZero() {
			if baseField.Kind() == reflect.Struct {
				mergeStruct(baseField, overrideField)
			} else {
				baseField.Set(overrideField)
			}
		}
	}
}
