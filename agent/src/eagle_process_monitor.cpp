// eagle_process_monitor.cpp - Process behavior monitoring implementation
//
// Comprehensive process monitoring for detecting injection, hollowing,
// sideloading, API unhooking, and other process manipulation techniques.
//
// SECURITY: This is a DEFENSIVE monitoring module.

#include "eagle_process_monitor.h"
#include "eagle_common.h"
#include <algorithm>
#include <cstring>
#include <sstream>

namespace eagle {

// ===========================================================================
// ProcessMonitor implementation
// ===========================================================================

ProcessMonitor::ProcessMonitor() : initialized_(false) {}

ProcessMonitor::~ProcessMonitor() { Clear(); }

bool ProcessMonitor::Initialize() {
    initialized_ = true;
    events_.reserve(4096);
    return true;
}

void ProcessMonitor::AddEvent(const ProcessEvent& event) {
    std::lock_guard<std::mutex> lock(mutex_);
    events_.push_back(event);
    UpdateProcessInfo(event);
}

void ProcessMonitor::UpdateProcessInfo(const ProcessEvent& event) {
    auto& info = process_map_[event.process_id];
    info.pid = event.process_id;
    if (!event.process_name.empty()) {
        info.name = event.process_name;
    }

    switch (event.type) {
        case ProcessEventType::kProcessCreate:
            info.is_alive = true;
            info.create_time = event.timestamp;
            info.parent_pid = event.target_pid; // stored in target_pid for create
            break;
        case ProcessEventType::kProcessTerminate:
            info.is_alive = false;
            info.exit_time = event.timestamp;
            break;
        case ProcessEventType::kThreadCreate:
            info.thread_count++;
            break;
        case ProcessEventType::kThreadTerminate:
            if (info.thread_count > 0) info.thread_count--;
            break;
        case ProcessEventType::kModuleLoad:
            info.module_count++;
            break;
        case ProcessEventType::kModuleUnload:
            if (info.module_count > 0) info.module_count--;
            break;
        default:
            break;
    }
}

void ProcessMonitor::RecordProcessCreate(uint32_t pid, uint32_t parent_pid,
                                          const char* name, const char* path,
                                          const char* cmd_line,
                                          bool suspended) {
    ProcessEvent event;
    event.type = ProcessEventType::kProcessCreate;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.process_name = name ? name : "";
    event.target_pid = parent_pid;
    event.path = path ? path : "";
    event.extra = cmd_line ? std::string("cmdline=") + cmd_line : "";
    if (suspended) event.extra += " [SUSPENDED]";
    event.success = true;

    AddEvent(event);

    std::lock_guard<std::mutex> lock(mutex_);
    auto& info = process_map_[pid];
    info.pid = pid;
    info.parent_pid = parent_pid;
    info.name = name ? name : "";
    info.full_path = path ? path : "";
    info.command_line = cmd_line ? cmd_line : "";
    info.create_time = event.timestamp;
    info.is_alive = true;
    info.is_suspended = suspended;
}

void ProcessMonitor::RecordProcessTerminate(uint32_t pid, uint32_t exit_code) {
    ProcessEvent event;
    event.type = ProcessEventType::kProcessTerminate;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.process_name = ResolveProcessName(pid);
    event.extra = "exit_code=" + std::to_string(exit_code);
    event.success = true;

    AddEvent(event);

    std::lock_guard<std::mutex> lock(mutex_);
    auto it = process_map_.find(pid);
    if (it != process_map_.end()) {
        it->second.is_alive = false;
        it->second.exit_time = event.timestamp;
    }
}

void ProcessMonitor::RecordThreadCreate(uint32_t pid, uint32_t tid,
                                         uint64_t start_address,
                                         bool suspended) {
    ProcessEvent event;
    event.type = ProcessEventType::kThreadCreate;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.process_name = ResolveProcessName(pid);
    event.thread_id = tid;
    event.address = start_address;
    event.extra = suspended ? "suspended" : "running";
    event.success = true;

    AddEvent(event);
}

void ProcessMonitor::RecordThreadTerminate(uint32_t pid, uint32_t tid) {
    ProcessEvent event;
    event.type = ProcessEventType::kThreadTerminate;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.process_name = ResolveProcessName(pid);
    event.thread_id = tid;
    event.success = true;

    AddEvent(event);
}

void ProcessMonitor::RecordModuleLoad(uint32_t pid, const char* path,
                                       uint64_t base, uint64_t size) {
    ProcessEvent event;
    event.type = ProcessEventType::kModuleLoad;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.process_name = ResolveProcessName(pid);
    event.module_path = path ? path : "";
    event.module_base = base;
    event.module_size = size;
    event.success = true;

    AddEvent(event);
}

void ProcessMonitor::RecordModuleUnload(uint32_t pid, uint64_t base) {
    ProcessEvent event;
    event.type = ProcessEventType::kModuleUnload;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.process_name = ResolveProcessName(pid);
    event.module_base = base;
    event.success = true;

    AddEvent(event);
}

void ProcessMonitor::RecordMemoryAlloc(uint32_t pid, uint32_t target_pid,
                                        uint64_t address, uint64_t size,
                                        uint32_t protection,
                                        uint32_t alloc_type) {
    ProcessEvent event;
    event.type = ProcessEventType::kMemoryAlloc;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.process_name = ResolveProcessName(pid);
    event.target_pid = target_pid;
    event.target_name = ResolveProcessName(target_pid);
    event.address = address;
    event.size = size;
    event.protection = protection;
    event.alloc_type = alloc_type;
    event.success = (address != 0);

    AddEvent(event);
}

void ProcessMonitor::RecordMemoryProtect(uint32_t pid, uint32_t target_pid,
                                          uint64_t address, uint64_t size,
                                          uint32_t new_protection) {
    ProcessEvent event;
    event.type = ProcessEventType::kMemoryProtect;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.process_name = ResolveProcessName(pid);
    event.target_pid = target_pid;
    event.target_name = ResolveProcessName(target_pid);
    event.address = address;
    event.size = size;
    event.protection = new_protection;
    event.success = true;

    AddEvent(event);
}

void ProcessMonitor::RecordMemoryWrite(uint32_t pid, uint32_t target_pid,
                                        uint64_t address, uint64_t size) {
    ProcessEvent event;
    event.type = ProcessEventType::kMemoryWrite;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.process_name = ResolveProcessName(pid);
    event.target_pid = target_pid;
    event.target_name = ResolveProcessName(target_pid);
    event.address = address;
    event.size = size;
    event.success = true;

    AddEvent(event);
}

void ProcessMonitor::RecordHandleOpen(uint32_t pid, uint32_t target_pid,
                                       uint64_t handle, uint32_t access,
                                       const char* object_type) {
    ProcessEvent event;
    event.type = ProcessEventType::kHandleOpen;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.process_name = ResolveProcessName(pid);
    event.target_pid = target_pid;
    event.target_name = ResolveProcessName(target_pid);
    event.handle = handle;
    event.desired_access = access;
    event.object_type = object_type ? object_type : "Process";
    event.success = (handle != 0);

    AddEvent(event);
}

void ProcessMonitor::RecordHandleDuplicate(uint32_t pid, uint32_t source_pid,
                                            uint32_t target_pid,
                                            uint64_t handle,
                                            uint32_t access) {
    ProcessEvent event;
    event.type = ProcessEventType::kHandleDuplicate;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.process_name = ResolveProcessName(pid);
    event.target_pid = target_pid;
    event.target_name = ResolveProcessName(target_pid);
    event.handle = handle;
    event.desired_access = access;
    event.extra = "source_pid=" + std::to_string(source_pid);
    event.success = (handle != 0);

    AddEvent(event);
}

void ProcessMonitor::RecordDebugEvent(uint32_t pid, uint32_t event_type,
                                       const char* details) {
    ProcessEvent event;
    event.type = ProcessEventType::kDebugEvent;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.process_name = ResolveProcessName(pid);
    event.extra = std::string("debug_event_type=") + std::to_string(event_type);
    if (details) event.extra += std::string(" ") + details;
    event.success = true;

    AddEvent(event);
}

std::vector<ProcessEvent> ProcessMonitor::GetEvents() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return events_;
}

std::vector<ProcessEvent> ProcessMonitor::GetEventsByType(
    ProcessEventType type) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<ProcessEvent> result;
    for (const auto& e : events_) {
        if (e.type == type) result.push_back(e);
    }
    return result;
}

std::vector<ProcessEvent> ProcessMonitor::GetEventsByProcess(uint32_t pid) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<ProcessEvent> result;
    for (const auto& e : events_) {
        if (e.process_id == pid || e.target_pid == pid) {
            result.push_back(e);
        }
    }
    return result;
}

ProcessInfo* ProcessMonitor::GetProcessInfo(uint32_t pid) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = process_map_.find(pid);
    if (it != process_map_.end()) return &it->second;
    return nullptr;
}

std::vector<ProcessInfo> ProcessMonitor::GetAllProcesses() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<ProcessInfo> result;
    result.reserve(process_map_.size());
    for (const auto& pair : process_map_) {
        result.push_back(pair.second);
    }
    return result;
}

// ---------------------------------------------------------------------------
// Injection detection
// ---------------------------------------------------------------------------

std::vector<InjectionFinding> ProcessMonitor::DetectInjections() const {
    std::vector<InjectionFinding> findings;

    auto hollow = DetectProcessHollowing();
    findings.insert(findings.end(), hollow.begin(), hollow.end());

    auto hijack = DetectThreadHijacking();
    findings.insert(findings.end(), hijack.begin(), hijack.end());

    auto apc = DetectAPCInjection();
    findings.insert(findings.end(), apc.begin(), apc.end());

    auto handle = DetectHandleInjection();
    findings.insert(findings.end(), handle.begin(), handle.end());

    return findings;
}

std::vector<InjectionFinding> ProcessMonitor::DetectProcessHollowing() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<InjectionFinding> findings;

    // Look for: CreateProcess(suspended) → MemoryAlloc → MemoryWrite → ThreadCreate(resume)
    for (const auto& e : events_) {
        if (e.type != ProcessEventType::kProcessCreate) continue;
        if (e.extra.find("SUSPENDED") == std::string::npos) continue;

        uint32_t target_pid = e.process_id;
        bool has_alloc = false, has_write = false, has_resume = false;

        for (const auto& te : events_) {
            if (te.target_pid != target_pid) continue;

            if (te.type == ProcessEventType::kMemoryAlloc &&
                te.process_id != target_pid) {
                has_alloc = true;
            }
            if (te.type == ProcessEventType::kMemoryWrite &&
                te.process_id != target_pid) {
                has_write = true;
            }
            if (te.type == ProcessEventType::kThreadCreate &&
                te.extra.find("suspended") == std::string::npos &&
                te.process_id != target_pid) {
                has_resume = true;
            }
        }

        if (has_alloc && has_write) {
            InjectionFinding f;
            f.pattern = InjectionPattern::kProcessHollowing;
            f.source_pid = e.target_pid; // parent who created
            f.source_name = e.process_name;
            f.target_pid = target_pid;
            f.target_name = ResolveProcessName(target_pid);
            f.timestamp = e.timestamp;
            f.confidence = has_resume ? 0.95 : 0.75;
            f.technique_id = "T1055.012";
            f.evidence = {"Process created suspended",
                          "Cross-process memory allocation",
                          "Cross-process memory write"};
            if (has_resume) f.evidence.push_back("Thread resumed");
            f.description = "Process hollowing detected: legitimate process "
                           "created suspended, memory replaced with payload";
            findings.push_back(f);
        }
    }

    return findings;
}

std::vector<InjectionFinding> ProcessMonitor::DetectThreadHijacking() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<InjectionFinding> findings;

    // Look for: OpenThread → SuspendThread → MemoryWrite → SetThreadContext → ResumeThread
    // Group by target process
    std::unordered_map<uint32_t, std::vector<const ProcessEvent*>> by_target;
    for (const auto& e : events_) {
        if (e.target_pid != 0 && e.target_pid != e.process_id) {
            by_target[e.target_pid].push_back(&e);
        }
    }

    for (const auto& pair : by_target) {
        bool has_write = false, has_thread_op = false;
        uint32_t source_pid = 0;

        for (const auto* e : pair.second) {
            if (e->type == ProcessEventType::kMemoryWrite) {
                has_write = true;
                source_pid = e->process_id;
            }
            if (e->type == ProcessEventType::kThreadCreate) {
                has_thread_op = true;
            }
        }

        if (has_write && has_thread_op) {
            InjectionFinding f;
            f.pattern = InjectionPattern::kThreadHijacking;
            f.source_pid = source_pid;
            f.source_name = ResolveProcessName(source_pid);
            f.target_pid = pair.first;
            f.target_name = ResolveProcessName(pair.first);
            f.timestamp = pair.second[0]->timestamp;
            f.confidence = 0.7;
            f.technique_id = "T1055.003";
            f.evidence = {"Cross-process memory write", "Thread manipulation"};
            f.description = "Thread hijacking: thread in target process "
                           "manipulated to execute injected code";
            findings.push_back(f);
        }
    }

    return findings;
}

std::vector<InjectionFinding> ProcessMonitor::DetectAPCInjection() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<InjectionFinding> findings;

    // Look for: MemoryAlloc → MemoryWrite → DebugEvent(APC) in target
    std::unordered_map<uint32_t, bool> has_alloc, has_write, has_apc;
    std::unordered_map<uint32_t, uint32_t> source_map;

    for (const auto& e : events_) {
        if (e.target_pid == 0 || e.target_pid == e.process_id) continue;

        if (e.type == ProcessEventType::kMemoryAlloc) {
            has_alloc[e.target_pid] = true;
            source_map[e.target_pid] = e.process_id;
        }
        if (e.type == ProcessEventType::kMemoryWrite) {
            has_write[e.target_pid] = true;
        }
        if (e.type == ProcessEventType::kDebugEvent &&
            e.extra.find("APC") != std::string::npos) {
            has_apc[e.target_pid] = true;
        }
    }

    for (const auto& pair : has_alloc) {
        uint32_t target = pair.first;
        if (has_write[target] && has_apc[target]) {
            InjectionFinding f;
            f.pattern = InjectionPattern::kAPCInjection;
            f.source_pid = source_map[target];
            f.source_name = ResolveProcessName(source_map[target]);
            f.target_pid = target;
            f.target_name = ResolveProcessName(target);
            f.timestamp = GetTickCount64();
            f.confidence = 0.8;
            f.technique_id = "T1055.004";
            f.evidence = {"Cross-process memory allocation",
                          "Cross-process memory write",
                          "APC queued in target thread"};
            f.description = "APC injection: payload written to target process, "
                           "APC queued to execute in target thread context";
            findings.push_back(f);
        }
    }

    return findings;
}

std::vector<InjectionFinding> ProcessMonitor::DetectHandleInjection() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<InjectionFinding> findings;

    for (const auto& e : events_) {
        if (e.type != ProcessEventType::kHandleDuplicate) continue;
        if (e.target_pid == 0 || e.target_pid == e.process_id) continue;

        // Check if the duplicated handle has high-privilege access
        if (e.desired_access & 0x001F0FFF) { // PROCESS_ALL_ACCESS
            InjectionFinding f;
            f.pattern = InjectionPattern::kHandleDuplicate;
            f.source_pid = e.process_id;
            f.source_name = e.process_name;
            f.target_pid = e.target_pid;
            f.target_name = ResolveProcessName(e.target_pid);
            f.timestamp = e.timestamp;
            f.confidence = 0.6;
            f.technique_id = "T1055";
            f.evidence = {"Handle duplicated with PROCESS_ALL_ACCESS",
                          "Handle: " + std::to_string(e.handle)};
            f.description = "Handle duplication injection: privileged handle "
                           "duplicated to enable cross-process operations";
            findings.push_back(f);
        }
    }

    return findings;
}

bool ProcessMonitor::DetectParentSpoofing(uint32_t pid) const {
    std::lock_guard<std::mutex> lock(mutex_);

    auto it = process_map_.find(pid);
    if (it == process_map_.end()) return false;

    const auto& info = it->second;

    // Check if the parent PID matches what we'd expect
    // If a process claims explorer.exe as parent but was actually
    // created by a different process, it's spoofed
    for (const auto& e : events_) {
        if (e.type == ProcessEventType::kProcessCreate &&
            e.process_id == pid) {
            // The actual creator is e.process_id's parent
            // If the reported parent (info.parent_pid) doesn't match
            // the actual creator, it's spoofed
            return false; // Simplified - would need more context
        }
    }

    return false;
}

std::vector<ProcessMonitor::SideloadFinding>
ProcessMonitor::DetectDLLSideloading() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<SideloadFinding> findings;

    for (const auto& e : events_) {
        if (e.type != ProcessEventType::kModuleLoad) continue;

        std::string path_lower = e.module_path;
        std::transform(path_lower.begin(), path_lower.end(),
                       path_lower.begin(), ::tolower);

        // Check if DLL is loaded from suspicious location
        if (process_util::IsSuspiciousPath(e.module_path.c_str())) {
            SideloadFinding f;
            f.pid = e.process_id;
            f.process_name = e.process_name;
            f.dll_path = e.module_path;
            f.expected_location = "System32 or application directory";
            f.confidence = 0.7;
            f.description = "DLL loaded from suspicious path: " + e.module_path;
            findings.push_back(f);
        }

        // Check if system DLL is loaded from wrong location
        if (process_util::IsSystemDLL(e.module_path.c_str())) {
            if (path_lower.find("\\system32\\") == std::string::npos &&
                path_lower.find("\\syswow64\\") == std::string::npos &&
                path_lower.find("\\winsxs\\") == std::string::npos) {
                SideloadFinding f;
                f.pid = e.process_id;
                f.process_name = e.process_name;
                f.dll_path = e.module_path;
                f.expected_location = "System32/SysWOW64/WinSxS";
                f.confidence = 0.9;
                f.description = "System DLL loaded from unexpected location: " +
                               e.module_path;
                findings.push_back(f);
            }
        }
    }

    return findings;
}

std::vector<ProcessMonitor::UnhookFinding>
ProcessMonitor::DetectAPIUnhooking() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<UnhookFinding> findings;

    // Look for memory writes to ntdll.dll .text section
    for (const auto& e : events_) {
        if (e.type != ProcessEventType::kMemoryWrite) continue;
        if (e.target_pid != 0 && e.target_pid != e.process_id) continue;

        // Check if the write target is in ntdll.dll
        // This is a simplified check - in practice, we'd need to
        // resolve the module at the write address
        if (e.extra.find("ntdll") != std::string::npos ||
            e.extra.find(".text") != std::string::npos) {
            UnhookFinding f;
            f.pid = e.process_id;
            f.process_name = e.process_name;
            f.module = "ntdll.dll";
            f.address = e.address;
            f.confidence = 0.8;
            f.description = "Write to ntdll.dll code section at 0x" +
                           std::to_string(e.address) +
                           " - possible API unhooking";
            findings.push_back(f);
        }

        // Check for RWX protection on ntdll
        if (e.type == ProcessEventType::kMemoryProtect &&
            e.protection == 0x40 /* PAGE_EXECUTE_READWRITE */) {
            if (e.extra.find("ntdll") != std::string::npos) {
                UnhookFinding f;
                f.pid = e.process_id;
                f.process_name = e.process_name;
                f.module = "ntdll.dll";
                f.address = e.address;
                f.confidence = 0.7;
                f.description = "ntdll.dll memory set to RWX - "
                               "possible unhooking preparation";
                findings.push_back(f);
            }
        }
    }

    return findings;
}

ProcessMonitor::ProcessAnalysis ProcessMonitor::Analyze() const {
    std::lock_guard<std::mutex> lock(mutex_);

    ProcessAnalysis analysis;
    analysis.total_events = static_cast<uint32_t>(events_.size());

    for (const auto& e : events_) {
        switch (e.type) {
            case ProcessEventType::kProcessCreate:
                analysis.processes_created++;
                break;
            case ProcessEventType::kProcessTerminate:
                analysis.processes_terminated++;
                break;
            case ProcessEventType::kModuleLoad:
                analysis.modules_loaded++;
                break;
            default:
                break;
        }

        if (IsCrossProcessOp(e)) {
            analysis.cross_process_ops++;
        }
    }

    // Run detectors (unlock first to avoid deadlock)
    // For simplicity, we'll count from the findings
    analysis.injection_findings = 0; // Would call DetectInjections()
    analysis.sideload_findings = 0;  // Would call DetectDLLSideloading()
    analysis.unhook_findings = 0;    // Would call DetectAPIUnhooking()

    analysis.has_suspicious_activity =
        analysis.cross_process_ops > 5 ||
        analysis.injection_findings > 0 ||
        analysis.sideload_findings > 0;

    return analysis;
}

void ProcessMonitor::Clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    events_.clear();
    process_map_.clear();
}

std::string ProcessMonitor::ResolveProcessName(uint32_t pid) const {
    auto it = process_map_.find(pid);
    if (it != process_map_.end() && !it->second.name.empty()) {
        return it->second.name;
    }
    return "PID_" + std::to_string(pid);
}

bool ProcessMonitor::IsSystemProcess(uint32_t pid) const {
    return pid <= 4; // System, Idle, System Idle Process
}

bool ProcessMonitor::IsSuspiciousMemoryProtection(uint32_t protection) const {
    return (protection == 0x40); // PAGE_EXECUTE_READWRITE
}

bool ProcessMonitor::IsCrossProcessOp(const ProcessEvent& event) const {
    return (event.target_pid != 0 &&
            event.target_pid != event.process_id);
}

// ===========================================================================
// process_util namespace implementation
// ===========================================================================

namespace process_util {

std::string GetProcessPath(uint32_t pid) {
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProcess) return "";

    char path[MAX_PATH] = {};
    DWORD size = sizeof(path);
    QueryFullProcessImageNameA(hProcess, 0, path, &size);
    CloseHandle(hProcess);

    return std::string(path);
}

std::string GetProcessCommandLine(uint32_t pid) {
    // Requires reading PEB of target process - simplified here
    return "";
}

uint32_t GetParentPID(uint32_t pid) {
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);

    uint32_t parent = 0;
    if (Process32FirstW(hSnapshot, &pe)) {
        do {
            if (pe.th32ProcessID == pid) {
                parent = pe.th32ParentProcessID;
                break;
            }
        } while (Process32NextW(hSnapshot, &pe));
    }

    CloseHandle(hSnapshot);
    return parent;
}

std::string GetIntegrityLevel(HANDLE process) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(process, TOKEN_QUERY, &token)) return "unknown";

    DWORD info_len = 0;
    GetTokenInformation(token, TokenIntegrityLevel, nullptr, 0, &info_len);
    if (info_len == 0) { CloseHandle(token); return "unknown"; }

    std::vector<uint8_t> buffer(info_len);
    auto* til = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(buffer.data());

    if (!GetTokenInformation(token, TokenIntegrityLevel, til, info_len, &info_len)) {
        CloseHandle(token);
        return "unknown";
    }

    DWORD integrity = *GetSidSubAuthority(til->Label.Sid,
        *GetSidSubAuthorityCount(til->Label.Sid) - 1);

    CloseHandle(token);

    if (integrity >= 0x4000) return "system";
    if (integrity >= 0x3000) return "high";
    if (integrity >= 0x2000) return "medium";
    if (integrity >= 0x1000) return "low";
    return "untrusted";
}

bool IsProcessElevated(HANDLE process) {
    return GetIntegrityLevel(process) == "high" ||
           GetIntegrityLevel(process) == "system";
}

uint32_t GetProcessSessionId(uint32_t pid) {
    DWORD session_id = 0;
    ProcessIdToSessionId(pid, &session_id);
    return session_id;
}

bool IsSystemDLL(const char* dll_path) {
    if (!dll_path) return false;

    static const char* system_dlls[] = {
        "ntdll.dll", "kernel32.dll", "kernelbase.dll",
        "advapi32.dll", "user32.dll", "gdi32.dll",
        "shell32.dll", "ole32.dll", "oleaut32.dll",
        "ws2_32.dll", "wininet.dll", "crypt32.dll",
        "secur32.dll", "netapi32.dll", "psapi.dll",
        "msvcrt.dll", "ucrtbase.dll", "msvcp_win.dll",
        nullptr
    };

    // Extract just the filename
    const char* filename = strrchr(dll_path, '\\');
    if (filename) filename++;
    else filename = dll_path;

    char lower[MAX_PATH] = {};
    strncpy(lower, filename, sizeof(lower) - 1);
    for (char* p = lower; *p; p++) *p = static_cast<char>(tolower(*p));

    for (int i = 0; system_dlls[i]; i++) {
        if (strcmp(lower, system_dlls[i]) == 0) return true;
    }

    return false;
}

bool IsSuspiciousPath(const char* path) {
    if (!path) return false;

    std::string lower(path);
    std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);

    static const char* suspicious[] = {
        "\\temp\\", "\\tmp\\", "\\appdata\\local\\temp\\",
        "\\downloads\\", "\\desktop\\", "\\public\\",
        "\\windows\\tasks\\", "\\windows\\debug\\",
        nullptr
    };

    for (int i = 0; suspicious[i]; i++) {
        if (lower.find(suspicious[i]) != std::string::npos) return true;
    }

    return false;
}

const char* ProtectionName(uint32_t protection) {
    switch (protection & 0xFF) {
        case 0x01: return "PAGE_NOACCESS";
        case 0x02: return "PAGE_READONLY";
        case 0x04: return "PAGE_READWRITE";
        case 0x08: return "PAGE_WRITECOPY";
        case 0x10: return "PAGE_EXECUTE";
        case 0x20: return "PAGE_EXECUTE_READ";
        case 0x40: return "PAGE_EXECUTE_READWRITE";
        case 0x80: return "PAGE_EXECUTE_WRITECOPY";
        default:   return "UNKNOWN";
    }
}

const char* AllocTypeName(uint32_t alloc_type) {
    if (alloc_type & 0x1000000) return "MEM_COMMIT";
    if (alloc_type & 0x2000) return "MEM_RESERVE";
    if (alloc_type & 0x80000) return "MEM_RESET";
    if (alloc_type & 0x200000) return "MEM_LARGE_PAGES";
    return "UNKNOWN";
}

std::vector<ThreadInfo> EnumerateThreads(uint32_t pid) {
    std::vector<ThreadInfo> result;

    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) return result;

    THREADENTRY32 te = {};
    te.dwSize = sizeof(te);

    if (Thread32First(hSnapshot, &te)) {
        do {
            if (te.th32OwnerProcessID == pid) {
                ThreadInfo info;
                info.tid = te.th32ThreadID;
                info.pid = te.th32ThreadID;
                info.start_address = 0;
                info.teb = 0;
                info.is_suspended = false;
                info.priority = te.tpBasePri;
                result.push_back(info);
            }
        } while (Thread32Next(hSnapshot, &te));
    }

    CloseHandle(hSnapshot);
    return result;
}

std::vector<ModuleInfo> EnumerateModules(uint32_t pid) {
    std::vector<ModuleInfo> result;

    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid);
    if (hSnapshot == INVALID_HANDLE_VALUE) return result;

    MODULEENTRY32W me = {};
    me.dwSize = sizeof(me);

    if (Module32FirstW(hSnapshot, &me)) {
        do {
            ModuleInfo info;
            char name[MAX_PATH] = {};
            WideCharToMultiByte(CP_UTF8, 0, me.szModule, -1,
                                name, sizeof(name), nullptr, nullptr);
            info.name = name;

            char path[MAX_PATH] = {};
            WideCharToMultiByte(CP_UTF8, 0, me.szExePath, -1,
                                path, sizeof(path), nullptr, nullptr);
            info.path = path;

            info.base = reinterpret_cast<uint64_t>(me.modBaseAddr);
            info.size = me.modBaseSize;
            info.checksum = 0;
            result.push_back(info);
        } while (Module32NextW(hSnapshot, &me));
    }

    CloseHandle(hSnapshot);
    return result;
}

} // namespace process_util

} // namespace eagle
