// eagle_process_monitor.h - Process behavior monitoring for EagleSandbox agent
//
// Monitors process creation, termination, thread activity, module loading,
// memory operations, and handle manipulation to detect injection, hollowing,
// and other process manipulation techniques.
//
// SECURITY: This is a DEFENSIVE monitoring module.
#pragma once

#ifndef EAGLE_PROCESS_MONITOR_H_
#define EAGLE_PROCESS_MONITOR_H_

#include <Windows.h>
#include <TlHelp32.h>
#include <cstdint>
#include <string>
#include <vector>
#include <mutex>
#include <unordered_map>
#include <functional>

namespace eagle {

// ---------------------------------------------------------------------------
// Process event types
// ---------------------------------------------------------------------------

enum class ProcessEventType : uint32_t {
    kProcessCreate = 0,
    kProcessTerminate,
    kThreadCreate,
    kThreadTerminate,
    kModuleLoad,
    kModuleUnload,
    kMemoryAlloc,
    kMemoryFree,
    kMemoryProtect,
    kMemoryWrite,
    kMemoryRead,
    kHandleOpen,
    kHandleDuplicate,
    kHandleClose,
    kDebugEvent,
    kRegistryWrite,
    kRegistryDelete,
    kServiceCreate,
    kServiceModify,
    kServiceStart,
    kServiceDelete,
    kScheduledTaskCreate,
    kFileCreate,
    kFileModify,
    kFileDelete,
    kNetworkConnect,
    kPrivilegeChange,
    kTokenManipulation,
    kClipboardAccess,
    kWindowCreate,
    kWindowDestroy,
    kInputInjection,
    kLast,
};

// Process event record
struct ProcessEvent {
    ProcessEventType type;
    uint64_t         timestamp;
    uint32_t         process_id;
    uint32_t         thread_id;
    std::string      process_name;

    // Target (for cross-process operations)
    uint32_t         target_pid;
    std::string      target_name;

    // Memory operation details
    uint64_t         address;
    uint64_t         size;
    uint32_t         protection;     // PAGE_* flags
    uint32_t         alloc_type;     // MEM_* flags

    // Handle details
    uint64_t         handle;
    uint32_t         desired_access;
    std::string      object_type;

    // Module details
    std::string      module_path;
    uint64_t         module_base;
    uint64_t         module_size;

    // File/Registry details
    std::string      path;
    std::string      value_name;
    std::string      value_data;

    // Network details
    std::string      remote_addr;
    uint16_t         remote_port;
    std::string      protocol;

    // Extra context
    std::string      extra;
    bool             success;

    ProcessEvent() : type(ProcessEventType::kProcessCreate),
                     timestamp(0), process_id(0), thread_id(0),
                     target_pid(0), address(0), size(0),
                     protection(0), alloc_type(0), handle(0),
                     desired_access(0), module_base(0), module_size(0),
                     remote_port(0), success(true) {}
};

// ---------------------------------------------------------------------------
// Process information tracking
// ---------------------------------------------------------------------------

struct ProcessInfo {
    uint32_t    pid;
    uint32_t    parent_pid;
    std::string name;
    std::string full_path;
    std::string command_line;
    uint64_t    create_time;
    uint64_t    exit_time;
    bool        is_alive;
    bool        is_suspended;
    uint32_t    thread_count;
    uint32_t    module_count;
    uint32_t    handle_count;

    // Memory statistics
    uint64_t    working_set;
    uint64_t    virtual_size;
    uint64_t    peak_working_set;

    // Security context
    std::string user_name;
    std::string integrity_level;
    bool        is_elevated;
    uint32_t    session_id;

    ProcessInfo() : pid(0), parent_pid(0), create_time(0), exit_time(0),
                    is_alive(true), is_suspended(false), thread_count(0),
                    module_count(0), handle_count(0), working_set(0),
                    virtual_size(0), peak_working_set(0), is_elevated(false),
                    session_id(0) {}
};

// ---------------------------------------------------------------------------
// Injection detection patterns
// ---------------------------------------------------------------------------

enum class InjectionPattern : uint32_t {
    kNone = 0,
    kClassicDLLInjection,     // OpenProcess → VirtualAllocEx → Write → CreateRemoteThread
    kProcessHollowing,        // CreateProcess(suspended) → Unmap → Alloc → Write → Resume
    kThreadHijacking,         // OpenThread → Suspend → Write → SetContext → Resume
    kAPCInjection,            // QueueUserAPC to alertable thread
    kEarlyBirdAPC,            // APC to suspended thread before first instruction
    kAtomBombing,             // GlobalAddAtom + QueueUserAPC
    kHandleDuplicate,         // DuplicateHandle to inject via third process
    kModuleStomping,          // Load legitimate DLL then overwrite memory
    kReflectiveDLL,           // Self-loading DLL from memory
    kProcessDoppelganging,    // TxF transaction-based process creation
    kSectionMapping,          // MapViewOfSection for cross-process memory
    kPropagateShellcode,      // Shellcode that spreads to other processes
};

struct InjectionFinding {
    InjectionPattern pattern;
    uint32_t         source_pid;
    std::string      source_name;
    uint32_t         target_pid;
    std::string      target_name;
    uint64_t         timestamp;
    double           confidence;   // 0.0 - 1.0
    std::string      technique_id; // MITRE ATT&CK
    std::vector<std::string> evidence;
    std::string      description;
};

// ---------------------------------------------------------------------------
// ProcessMonitor class
// ---------------------------------------------------------------------------

class ProcessMonitor {
public:
    ProcessMonitor();
    ~ProcessMonitor();

    // Initialize the process monitor
    bool Initialize();

    // Record events (called from hooks)
    void RecordProcessCreate(uint32_t pid, uint32_t parent_pid,
                             const char* name, const char* path,
                             const char* cmd_line, bool suspended);
    void RecordProcessTerminate(uint32_t pid, uint32_t exit_code);
    void RecordThreadCreate(uint32_t pid, uint32_t tid,
                            uint64_t start_address, bool suspended);
    void RecordThreadTerminate(uint32_t pid, uint32_t tid);
    void RecordModuleLoad(uint32_t pid, const char* path,
                          uint64_t base, uint64_t size);
    void RecordModuleUnload(uint32_t pid, uint64_t base);
    void RecordMemoryAlloc(uint32_t pid, uint32_t target_pid,
                           uint64_t address, uint64_t size,
                           uint32_t protection, uint32_t alloc_type);
    void RecordMemoryProtect(uint32_t pid, uint32_t target_pid,
                             uint64_t address, uint64_t size,
                             uint32_t new_protection);
    void RecordMemoryWrite(uint32_t pid, uint32_t target_pid,
                           uint64_t address, uint64_t size);
    void RecordHandleOpen(uint32_t pid, uint32_t target_pid,
                          uint64_t handle, uint32_t access,
                          const char* object_type);
    void RecordHandleDuplicate(uint32_t pid, uint32_t source_pid,
                               uint32_t target_pid, uint64_t handle,
                               uint32_t access);
    void RecordDebugEvent(uint32_t pid, uint32_t event_type,
                          const char* details);

    // Get all events
    std::vector<ProcessEvent> GetEvents() const;
    std::vector<ProcessEvent> GetEventsByType(ProcessEventType type) const;
    std::vector<ProcessEvent> GetEventsByProcess(uint32_t pid) const;

    // Get process information
    ProcessInfo* GetProcessInfo(uint32_t pid);
    std::vector<ProcessInfo> GetAllProcesses() const;

    // Analysis
    std::vector<InjectionFinding> DetectInjections() const;
    std::vector<InjectionFinding> DetectProcessHollowing() const;
    std::vector<InjectionFinding> DetectThreadHijacking() const;
    std::vector<InjectionFinding> DetectAPCInjection() const;
    std::vector<InjectionFinding> DetectHandleInjection() const;

    // Detect parent PID spoofing
    bool DetectParentSpoofing(uint32_t pid) const;

    // Detect DLL sideloading
    struct SideloadFinding {
        uint32_t    pid;
        std::string process_name;
        std::string dll_path;
        std::string expected_location;
        double      confidence;
        std::string description;
    };
    std::vector<SideloadFinding> DetectDLLSideloading() const;

    // Detect API unhooking
    struct UnhookFinding {
        uint32_t    pid;
        std::string process_name;
        std::string module;
        std::string function_name;
        uint64_t    address;
        double      confidence;
        std::string description;
    };
    std::vector<UnhookFinding> DetectAPIUnhooking() const;

    // Get analysis summary
    struct ProcessAnalysis {
        uint32_t total_events;
        uint32_t processes_created;
        uint32_t processes_terminated;
        uint32_t modules_loaded;
        uint32_t cross_process_ops;
        uint32_t injection_findings;
        uint32_t sideload_findings;
        uint32_t unhook_findings;
        bool     has_suspicious_activity;
        std::vector<std::string> findings;
    };
    ProcessAnalysis Analyze() const;

    // Clear all data
    void Clear();

private:
    mutable std::mutex mutex_;
    std::vector<ProcessEvent> events_;
    std::unordered_map<uint32_t, ProcessInfo> process_map_;
    bool initialized_;

    // Internal helpers
    void AddEvent(const ProcessEvent& event);
    void UpdateProcessInfo(const ProcessEvent& event);
    std::string ResolveProcessName(uint32_t pid) const;
    bool IsSystemProcess(uint32_t pid) const;
    bool IsSuspiciousMemoryProtection(uint32_t protection) const;
    bool IsCrossProcessOp(const ProcessEvent& event) const;
};

// ---------------------------------------------------------------------------
// Utility functions
// ---------------------------------------------------------------------------

namespace process_util {

// Get the full path of a process by PID
std::string GetProcessPath(uint32_t pid);

// Get the command line of a process by PID
std::string GetProcessCommandLine(uint32_t pid);

// Get the parent PID of a process
uint32_t GetParentPID(uint32_t pid);

// Get the integrity level of a process
std::string GetIntegrityLevel(HANDLE process);

// Check if a process is elevated (running as admin)
bool IsProcessElevated(HANDLE process);

// Get the session ID of a process
uint32_t GetProcessSessionId(uint32_t pid);

// Check if a DLL is a system DLL (should only load from System32)
bool IsSystemDLL(const char* dll_path);

// Check if a path is in a suspicious location
bool IsSuspiciousPath(const char* path);

// Get the memory protection name
const char* ProtectionName(uint32_t protection);

// Get the allocation type name
const char* AllocTypeName(uint32_t alloc_type);

// Enumerate all threads in a process
struct ThreadInfo {
    uint32_t tid;
    uint32_t pid;
    uint64_t start_address;
    uint64_t teb;
    bool     is_suspended;
    int      priority;
};
std::vector<ThreadInfo> EnumerateThreads(uint32_t pid);

// Enumerate all modules in a process
struct ModuleInfo {
    std::string name;
    std::string path;
    uint64_t    base;
    uint64_t    size;
    uint32_t    checksum;
};
std::vector<ModuleInfo> EnumerateModules(uint32_t pid);

} // namespace process_util

} // namespace eagle

#endif // EAGLE_PROCESS_MONITOR_H_
