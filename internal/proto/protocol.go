// Package proto defines the wire protocol shared between the EagleSandbox
// analysis orchestrator (control plane, written in Go) and the guest-side
// monitoring agent (written in C++).
//
// This package is part of EagleSandbox, an independent, clean-room
// re-implementation of a behavioral malware analysis sandbox. No source code,
// data structures, or stylistic choices were copied from any pre-existing
// sandbox project. The protocol below is an original design.
package proto

import (
	"encoding/json"
	"errors"
)

// ErrMissingTaskID is returned when a report does not carry a task identifier.
var ErrMissingTaskID = errors.New("proto: missing task_id")

// EventCategory enumerates the high-level classes of monitored behavior.
type EventCategory string

const (
	CatProcess  EventCategory = "process"
	CatFile     EventCategory = "file"
	CatRegistry EventCategory = "registry"
	CatNetwork  EventCategory = "network"
	CatThread   EventCategory = "thread"
	CatMemory   EventCategory = "memory"
	CatService  EventCategory = "service"
	CatWmi      EventCategory = "wmi"
	CatModule   EventCategory = "module"
	CatSync     EventCategory = "sync"
	CatMisc     EventCategory = "misc"
	// CatAntiAnalysis carries events that reveal the sample probing the
	// analysis environment itself (VM / debugger / timing / user-activity
	// / anti-analysis-tool / host-fingerprint checks). Detecting these is the
	// core of EagleSandbox's anti-anti-sandbox capability.
	CatAntiAnalysis EventCategory = "anti_analysis"
)

// BehaviorEvent is a single observed action emitted by the guest agent.
//
// The agent fills a BehaviorEvent for every intercepted Win32 / native API
// call that is considered relevant for behavioral analysis. Fields are kept
// deliberately flat so that the rule engine and IOC extractor can operate on
// them without deep parsing.
type BehaviorEvent struct {
	Seq         int64         `json:"seq"`             // monotonic per-session sequence
	Timestamp   int64         `json:"ts"`              // unix microseconds
	Category    EventCategory `json:"cat"`             // behavior class
	API         string        `json:"api"`             // intercepted routine, e.g. CreateProcessW
	PID         uint32        `json:"pid"`             // process that performed the call
	PPID        uint32        `json:"ppid"`            // parent process id
	ProcessName string        `json:"pname"`           // image name of the caller
	Action      string        `json:"action"`          // semantic verb: create/write/setvalue/...
	Target      string        `json:"target"`          // path / url / ip / key / handle name
	Detail      string        `json:"detail"`          // free-form contextual payload
	Technique   string        `json:"tid,omitempty"`   // MITRE ATT&CK technique id tagged by the agent
	Success     bool          `json:"ok"`              // call return status
	Stack       []string      `json:"stack,omitempty"` // captured call stack frames (optional)
}

// Artifact describes a file or dump produced during the analysis run.
type Artifact struct {
	Kind   string `json:"kind"`   // dropped_file | screenshot | memory_dump | pcap
	Name   string `json:"name"`   // original name inside the guest
	SHA256 string `json:"sha256"` // content hash
	Size   int64  `json:"size"`   // bytes
	Path   string `json:"path"`   // relative storage path on the host
}

// AgentReport is the complete payload an agent uploads at the end (or in
// chunks) of an analysis task.
type AgentReport struct {
	TaskID     string          `json:"task_id"`
	AgentID    string          `json:"agent_id"`
	Hostname   string          `json:"hostname"`
	OSVersion  string          `json:"os"`
	StartedAt  int64           `json:"started_at"`
	FinishedAt int64           `json:"finished_at"`
	Events     []BehaviorEvent `json:"events"`
	Artifacts  []Artifact      `json:"artifacts,omitempty"`
}

// Validate performs a light sanity check on an incoming report.
func (r *AgentReport) Validate() error {
	if r.TaskID == "" {
		return ErrMissingTaskID
	}
	return nil
}

// ToJSON serialises the report to indented JSON (used for storage/debug).
func (r *AgentReport) ToJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// TaskSubmission is the request body used to register a new analysis task.
type TaskSubmission struct {
	SampleName   string `json:"sample_name"`
	SampleSHA256 string `json:"sample_sha256"`
	VMProfile    string `json:"vm_profile,omitempty"`
	Priority     int    `json:"priority,omitempty"`
	TimeoutSec   int    `json:"timeout_sec,omitempty"`
}

// API envelope types ---------------------------------------------------------

// SubmitResponse is returned after a task is registered.
type SubmitResponse struct {
	TaskID string `json:"task_id"`
	Status string `json:"status"`
}

// ErrorResponse is the standard error body for the HTTP API.
type ErrorResponse struct {
	Error string `json:"error"`
}

// EnvProfile is a realistic, non-virtualized host fingerprint that the guest
// agent is instructed to *present* to the analyzed sample. By supplying
// consumer-grade (rather than virtualization-grade) identifiers and plausible
// "used machine" signals, the analysis environment stops the sample from
// fingerprinting the sandbox. This is the anti-detection
// posture, expressed as data the agent consumes to spoof identification APIs.
//
// The profile is generated deterministically from the task id so that repeated
// analyses of the same sample yield a reproducible environment.
type EnvProfile struct {
	GeneratedAt        int64    `json:"generated_at"`
	Hostname           string   `json:"hostname"`
	Username           string   `json:"username"`
	Domain             string   `json:"domain"`
	MacAddress         string   `json:"mac_address"` // consumer-OUI address, never a VM vendor OUI
	BiosVendor         string   `json:"bios_vendor"`
	BiosSerial         string   `json:"bios_serial"`
	BoardVendor        string   `json:"board_vendor"`
	BoardProduct       string   `json:"board_product"`
	DiskModel          string   `json:"disk_model"`
	DiskSerial         string   `json:"disk_serial"`
	GpuName            string   `json:"gpu_name"`
	GpuDriverVersion   string   `json:"gpu_driver_version"`
	SystemManufacturer string   `json:"system_manufacturer"`
	CpuName            string   `json:"cpu_name"`
	BiosVersion        string   `json:"bios_version"`
	BiosReleaseDate    string   `json:"bios_release_date"`
	ProcessorCount     int      `json:"processor_count"`    // physical packages
	LogicalProcessors  int      `json:"logical_processors"` // logical cores
	RamMB              int      `json:"ram_mb"`
	ScreenWidth        int      `json:"screen_width"`
	ScreenHeight       int      `json:"screen_height"`
	MousePresent       bool     `json:"mouse_present"`
	KeyboardPresent    bool     `json:"keyboard_present"`
	InstalledSoftware  []string `json:"installed_software"`
	SystemLocale       string   `json:"system_locale"`
	LastBootMicros     int64    `json:"last_boot_micros"`
	UptimeSeconds      int64    `json:"uptime_seconds"`
}

// ProfileResponse is returned by the control plane for a task's environment
// profile. The guest agent fetches this on start-up and applies it.
type ProfileResponse struct {
	TaskID  string     `json:"task_id"`
	Profile EnvProfile `json:"profile"`
}
