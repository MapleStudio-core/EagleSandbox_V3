// eagle_anti_debug.cpp - Anti-debugging detection and countermeasures
//
// Implements comprehensive anti-debugging detection to protect the
// sandbox agent from being analyzed or disabled by malware.
//
// SECURITY: This is a DEFENSIVE module protecting the sandbox agent.

#include "eagle_anti_debug.h"
#include "eagle_common.h"
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <algorithm>
#include <cmath>

#pragma intrinsic(__rdtsc)

namespace eagle {

// ===========================================================================
// AntiDebugDetector implementation
// ===========================================================================

AntiDebugDetector::AntiDebugDetector()
    : debugger_detected_(false),
      detection_count_(0),
      pNtQueryInformationProcess_(nullptr),
      pNtSetInformationThread_(nullptr),
      pNtClose_(nullptr),
      pNtQueryObject_(nullptr),
      pNtQuerySystemInformation_(nullptr) {
    ResolveNtFunctions();
}

AntiDebugDetector::~AntiDebugDetector() = default;

bool AntiDebugDetector::ResolveNtFunctions() {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) {
        return false;
    }

    pNtQueryInformationProcess_ = reinterpret_cast<NtQueryInformationProcessFn>(
        GetProcAddress(ntdll, "NtQueryInformationProcess"));
    pNtSetInformationThread_ = reinterpret_cast<NtSetInformationThreadFn>(
        GetProcAddress(ntdll, "NtSetInformationThread"));
    pNtClose_ = reinterpret_cast<NtCloseFn>(
        GetProcAddress(ntdll, "NtClose"));
    pNtQueryObject_ = reinterpret_cast<NtQueryObjectFn>(
        GetProcAddress(ntdll, "NtQueryObject"));
    pNtQuerySystemInformation_ = reinterpret_cast<NtQuerySystemInformationFn>(
        GetProcAddress(ntdll, "NtQuerySystemInformation"));

    return (pNtQueryInformationProcess_ != nullptr);
}

std::vector<DebugCheckResult> AntiDebugDetector::RunAllChecks() {
    results_.clear();
    detection_count_ = 0;

    // Run each check
    struct CheckEntry {
        DebugCheckType type;
        const char* desc;
        bool (AntiDebugDetector::*check)();
    };

    CheckEntry checks[] = {
        {DebugCheckType::kIsDebuggerPresent, "IsDebuggerPresent",
         &AntiDebugDetector::CheckIsDebuggerPresent},
        {DebugCheckType::kPEBBeingDebugged, "PEB.BeingDebugged",
         &AntiDebugDetector::CheckPEBBeingDebugged},
        {DebugCheckType::kPEBNTGlobalFlag, "PEB.NtGlobalFlag",
         &AntiDebugDetector::CheckPEBNTGlobalFlag},
        {DebugCheckType::kProcessDebuggerFlags, "ProcessDebugFlags",
         &DebugCheckType::kProcessDebuggerFlags != nullptr ?
         &AntiDebugDetector::CheckDebugFlags : nullptr},
        {DebugCheckType::kNtQueryInformationProcess, "NtQueryInformationProcess",
         &AntiDebugDetector::CheckNtQueryInformationProcess},
        {DebugCheckType::kCheckRemoteDebugger, "CheckRemoteDebuggerPresent",
         &AntiDebugDetector::CheckRemoteDebugger},
        {DebugCheckType::kHardwareBreakpoints, "HardwareBreakpoints",
         &AntiDebugDetector::CheckHardwareBreakpoints},
        {DebugCheckType::kHeapFlags, "HeapFlags",
         &AntiDebugDetector::CheckHeapFlags},
        {DebugCheckType::kTimingCheck, "TimingCheck",
         &AntiDebugDetector::CheckTiming},
        {DebugCheckType::kNtClose, "NtClose",
         &AntiDebugDetector::CheckNtClose},
        {DebugCheckType::kUnhandledExceptionFilter, "UnhandledExceptionFilter",
         &AntiDebugDetector::CheckUnhandledExceptionFilter},
        {DebugCheckType::kSharedUserData, "SharedUserData",
         &AntiDebugDetector::CheckSharedUserDataKUSER_SHARED_DATA},
        {DebugCheckType::kCloseHandle, "CloseHandle",
         &AntiDebugDetector::CheckCloseHandleException},
    };

    for (const auto& entry : checks) {
        if (entry.check == nullptr) continue;

        DebugCheckResult result;
        result.type = entry.type;
        result.description = entry.desc;
        result.detected = (this->*(entry.check))();
        result.detail = result.detected ? 1 : 0;

        if (result.detected) {
            detection_count_++;
        }

        results_.push_back(result);
    }

    debugger_detected_ = (detection_count_ > 0);
    return results_;
}

bool AntiDebugDetector::CheckIsDebuggerPresent() {
    return ::IsDebuggerPresent() != FALSE;
}

bool AntiDebugDetector::CheckNtQueryInformationProcess(HANDLE process) {
    if (!pNtQueryInformationProcess_) return false;

    HANDLE hProcess = process ? process : GetCurrentProcess();
    DWORD debugger_present = 0;
    LONG status = pNtQueryInformationProcess_(
        hProcess,
        7, // ProcessDebugPort
        &debugger_present,
        sizeof(debugger_present),
        nullptr);

    return (status == 0 && debugger_present != 0);
}

bool AntiDebugDetector::CheckProcess32(HANDLE snapshot) {
    // Check if the process is being traced by looking at thread information
    if (!pNtQuerySystemInformation_) return false;

    // Query system information for process debug status
    ULONG buffer_size = 0;
    LONG status = pNtQuerySystemInformation_(
        5, // SystemProcessInformation
        nullptr, 0, &buffer_size);

    // This is expected to fail with STATUS_INFO_LENGTH_MISMATCH
    // The buffer_size will contain the required size
    return (buffer_size > 0);
}

bool AntiDebugDetector::CheckRemoteDebugger(HANDLE process) {
    HANDLE hProcess = process ? process : GetCurrentProcess();
    BOOL debugger_present = FALSE;

    if (!CheckRemoteDebuggerPresent(hProcess, &debugger_present)) {
        return false;
    }

    return debugger_present != FALSE;
}

bool AntiDebugDetector::CheckNtClose() {
    if (!pNtClose_) return false;

    // NtClose with an invalid handle should raise STATUS_INVALID_HANDLE
    // If a debugger is present, it will catch the exception
    __try {
        LONG status = pNtClose_(reinterpret_cast<HANDLE>(static_cast<uintptr_t>(0xDEADBEEF)));
        // If we get here without exception, a debugger caught it
        return (status != 0xC0000008L); // STATUS_INVALID_HANDLE
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        // Exception means no debugger - this is the expected behavior
        return false;
    }
}

bool AntiDebugDetector::CheckDebugFlags() {
    if (!pNtQueryInformationProcess_) return false;

    DWORD debug_flags = 0;
    LONG status = pNtQueryInformationProcess_(
        GetCurrentProcess(),
        0x1F, // ProcessDebugFlags
        &debug_flags,
        sizeof(debug_flags),
        nullptr);

    // If ProcessDebugFlags returns 0, a debugger is attached
    return (status == 0 && debug_flags == 0);
}

bool AntiDebugDetector::CheckHardwareBreakpoints() {
    // Check for hardware breakpoints via GetThreadContext
    HANDLE hThread = GetCurrentThread();
    CONTEXT ctx = {};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;

    if (!GetThreadContext(hThread, &ctx)) {
        return false;
    }

    // Check debug registers DR0-DR3
    return (ctx.Dr0 != 0 || ctx.Dr1 != 0 ||
            ctx.Dr2 != 0 || ctx.Dr3 != 0);
}

bool AntiDebugDetector::CheckTiming(uint32_t threshold_ms) {
    // Use RDTSC for high-resolution timing
    uint64_t start = __rdtsc();

    // Perform a simple operation that should take a consistent time
    volatile int sum = 0;
    for (int i = 0; i < 1000; i++) {
        sum += i;
    }

    uint64_t end = __rdtsc();
    uint64_t elapsed = end - start;

    // Convert to approximate milliseconds
    // Typical CPU runs at ~3GHz, so 1ms ≈ 3,000,000 cycles
    uint64_t elapsed_ms = elapsed / 3000000;

    // If it took much longer than expected, a debugger may be single-stepping
    return (elapsed_ms > threshold_ms);
}

bool AntiDebugDetector::CheckPEBBeingDebugged() {
    // Read PEB.BeingDebugged directly
    PEB* peb = nullptr;

#ifdef _WIN64
    peb = reinterpret_cast<PEB*>(__readgsqword(0x60));
#else
    peb = reinterpret_cast<PEB*>(__readfsword(0x30));
#endif

    if (!peb) return false;

    return (peb->BeingDebugged != 0);
}

bool AntiDebugDetector::CheckPEBNTGlobalFlag() {
    // PEB.NtGlobalFlag is set to 0x70 when a process is created under a debugger
    PEB* peb = nullptr;

#ifdef _WIN64
    peb = reinterpret_cast<PEB*>(__readgsqword(0x60));
#else
    peb = reinterpret_cast<PEB*>(__readfsword(0x30));
#endif

    if (!peb) return false;

    // NtGlobalFlag is at offset 0xBC (64-bit) or 0x68 (32-bit)
#ifdef _WIN64
    DWORD nt_global_flag = *reinterpret_cast<DWORD*>(
        reinterpret_cast<BYTE*>(peb) + 0xBC);
#else
    DWORD nt_global_flag = *reinterpret_cast<DWORD*>(
        reinterpret_cast<BYTE*>(peb) + 0x68);
#endif

    // FLG_HEAP_ENABLE_TAIL_CHECK (0x10) | FLG_HEAP_ENABLE_FREE_CHECK (0x20) |
    // FLG_HEAP_VALIDATE_PARAMETERS (0x40) = 0x70
    return (nt_global_flag & 0x70) != 0;
}

bool AntiDebugDetector::CheckHeapFlags() {
    // Check the heap flags for debugger indicators
    PEB* peb = nullptr;

#ifdef _WIN64
    peb = reinterpret_cast<PEB*>(__readgsqword(0x60));
#else
    peb = reinterpret_cast<PEB*>(__readfsword(0x30));
#endif

    if (!peb) return false;

    // Get the process heap
    HANDLE process_heap = peb->ProcessHeap;
    if (!process_heap) return false;

    // Read heap flags
    // In Windows 10+, the heap structure has changed
    // For older versions, check the Flags field
    DWORD heap_flags = 0;

#ifdef _WIN64
    heap_flags = *reinterpret_cast<DWORD*>(
        reinterpret_cast<BYTE*>(process_heap) + 0x70);
#else
    heap_flags = *reinterpret_cast<DWORD*>(
        reinterpret_cast<BYTE*>(process_heap) + 0x40);
#endif

    // HEAP_GROWABLE (0x02) should be set, but if debugger-specific flags
    // are present, it indicates debugging
    return (heap_flags & 0x70) != 0;
}

bool AntiDebugDetector::CheckTLSCallbacks() {
    // Check if TLS callbacks are present (often used by packed malware)
    // This is more of a detection that can be used against us
    HMODULE hModule = GetModuleHandleW(nullptr);
    if (!hModule) return false;

    auto dos_header = reinterpret_cast<PIMAGE_DOS_HEADER>(hModule);
    if (dos_header->e_magic != IMAGE_DOS_SIGNATURE) return false;

    auto nt_headers = reinterpret_cast<PIMAGE_NT_HEADERS>(
        reinterpret_cast<BYTE*>(hModule) + dos_header->e_lfanew);
    if (nt_headers->Signature != IMAGE_NT_SIGNATURE) return false;

    // Get the TLS directory
    auto& tls_dir = nt_headers->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (tls_dir.VirtualAddress == 0) return false;

    // TLS callbacks present - could be used for anti-debug
    auto tls_dir_ptr = reinterpret_cast<PIMAGE_TLS_DIRECTORY>(
        reinterpret_cast<BYTE*>(hModule) + tls_dir.VirtualAddress);

    if (tls_dir_ptr->AddressOfCallBacks) {
        auto callbacks = reinterpret_cast<PIMAGE_TLS_CALLBACK*>(
            tls_dir_ptr->AddressOfCallBacks);
        if (callbacks && *callbacks) {
            return true; // TLS callbacks found
        }
    }

    return false;
}

bool AntiDebugDetector::CheckNtQueryObject() {
    if (!pNtQueryObject_) return false;

    // Try to query a debug object
    HANDLE hDebug = nullptr;
    // This is a simplified check - in practice, you'd need to
    // enumerate handles and check for debug object types
    return false;
}

bool AntiDebugDetector::CheckUnhandledExceptionFilter() {
    // Check if the unhandled exception filter has been modified
    LPTOP_LEVEL_EXCEPTION_FILTER original = SetUnhandledExceptionFilter(
        reinterpret_cast<LPTOP_LEVEL_EXCEPTION_FILTER>(1));

    // Restore the original filter
    SetUnhandledExceptionFilter(original);

    // If the original filter is not the default, a debugger may have set it
    return (original != nullptr &&
            reinterpret_cast<uintptr_t>(original) != 1);
}

bool AntiDebugDetector::CheckSharedUserDataKUSER_SHARED_DATA() {
    // KUSER_SHARED_DATA at 0x7FFE0000 contains a field that indicates debugging
    // Specifically, the KdDebuggerEnabled field at offset 0x2D4
    const BYTE* kuser_shared = reinterpret_cast<const BYTE*>(0x7FFE0000);

    // Check KdDebuggerEnabled (offset 0x2D4)
    BOOLEAN kd_enabled = *reinterpret_cast<const BOOLEAN*>(kuser_shared + 0x2D4);
    return (kd_enabled != FALSE);
}

bool AntiDebugDetector::CheckSetHandleInformation() {
    // Create a handle and try to set its protection
    HANDLE hEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if (!hEvent) return false;

    BOOL result = SetHandleInformation(hEvent, HANDLE_FLAG_PROTECT_FROM_CLOSE,
                                        HANDLE_FLAG_PROTECT_FROM_CLOSE);
    CloseHandle(hEvent);

    // If we can set protect-from-close, we might be in a sandbox
    // (debuggers typically can't handle this)
    return (result != FALSE);
}

bool AntiDebugDetector::CheckCloseHandleException() {
    // Create a handle and close it with an invalid value
    // If a debugger is present, it will catch the exception
    __try {
        CloseHandle(reinterpret_cast<HANDLE>(static_cast<uintptr_t>(0xBAADF00D)));
        return true; // Should not reach here without debugger
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return false; // Exception = no debugger (expected)
    }
}

uint64_t AntiDebugDetector::GetTimestampCounter() {
    return __rdtsc();
}

void AntiDebugDetector::RunTimingCheck(uint32_t iterations) {
    for (uint32_t i = 0; i < iterations; i++) {
        CheckTiming(50);
    }
}

// ===========================================================================
// AntiDebugCountermeasures implementation
// ===========================================================================

AntiDebugCountermeasures::AntiDebugCountermeasures()
    : active_(false),
      watchdog_thread_(nullptr),
      watchdog_interval_ms_(500),
      watchdog_running_(false) {}

AntiDebugCountermeasures::~AntiDebugCountermeasures() {
    StopDebuggerWatchdog();
    active_ = false;
}

bool AntiDebugCountermeasures::Initialize() {
    active_ = true;

    // Install our exception handler to catch debugger exceptions
    InstallExceptionHandler();

    // Remove any existing hardware breakpoints
    RemoveHardwareBreakpoints();

    return true;
}

bool AntiDebugCountermeasures::RemoveHardwareBreakpoints() {
    HANDLE hThread = GetCurrentThread();
    CONTEXT ctx = {};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;

    if (!GetThreadContext(hThread, &ctx)) {
        return false;
    }

    // Clear all debug registers
    ctx.Dr0 = 0;
    ctx.Dr1 = 0;
    ctx.Dr2 = 0;
    ctx.Dr3 = 0;
    ctx.Dr6 = 0;
    ctx.Dr7 = 0;

    if (!SetThreadContext(hThread, &ctx)) {
        return false;
    }

    // Also remove from all other threads in the process
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) return true;

    THREADENTRY32 te = {};
    te.dwSize = sizeof(te);

    DWORD current_pid = GetCurrentProcessId();
    DWORD current_tid = GetCurrentThreadId();

    if (Thread32First(hSnapshot, &te)) {
        do {
            if (te.th32OwnerProcessID == current_pid &&
                te.th32ThreadID != current_tid) {
                HANDLE hOtherThread = OpenThread(
                    THREAD_GET_CONTEXT | THREAD_SET_CONTEXT,
                    FALSE, te.th32ThreadID);
                if (hOtherThread) {
                    CONTEXT otherCtx = {};
                    otherCtx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                    if (GetThreadContext(hOtherThread, &otherCtx)) {
                        otherCtx.Dr0 = 0;
                        otherCtx.Dr1 = 0;
                        otherCtx.Dr2 = 0;
                        otherCtx.Dr3 = 0;
                        otherCtx.Dr6 = 0;
                        otherCtx.Dr7 = 0;
                        SetThreadContext(hOtherThread, &otherCtx);
                    }
                    CloseHandle(hOtherThread);
                }
            }
        } while (Thread32Next(hSnapshot, &te));
    }

    CloseHandle(hSnapshot);
    return true;
}

bool AntiDebugCountermeasures::HidePEBDebuggerFlag() {
    return PatchPEBField(0x02, 0); // BeingDebugged offset
}

bool AntiDebugCountermeasures::PatchProcessDebugPort() {
    // This is handled by hooking NtQueryInformationProcess
    // in the hook module. Here we just provide the interface.
    return true;
}

bool AntiDebugCountermeasures::HideDebugHandles() {
    // Hide debug-related handles from enumeration
    // This is handled by the hook module
    return true;
}

uint32_t AntiDebugCountermeasures::RemoveSoftwareBreakpoints(
    LPVOID start, SIZE_T size) {
    if (!start || size == 0) return 0;

    uint32_t removed = 0;
    BYTE* ptr = static_cast<BYTE*>(start);

    for (SIZE_T i = 0; i < size; i++) {
        if (ptr[i] == 0xCC) { // INT3 breakpoint
            // We need to know the original byte to restore it
            // For now, just count them
            removed++;
        }
    }

    return removed;
}

void AntiDebugCountermeasures::StartDebuggerWatchdog(uint32_t interval_ms) {
    if (watchdog_running_) return;

    watchdog_interval_ms_ = interval_ms;
    watchdog_running_ = true;

    watchdog_thread_ = CreateThread(
        nullptr, 0, WatchdogThread, this, 0, nullptr);
}

void AntiDebugCountermeasures::StopDebuggerWatchdog() {
    watchdog_running_ = false;
    if (watchdog_thread_) {
        WaitForSingleObject(watchdog_thread_, 2000);
        CloseHandle(watchdog_thread_);
        watchdog_thread_ = nullptr;
    }
}

DWORD WINAPI AntiDebugCountermeasures::WatchdogThread(LPVOID param) {
    auto* self = static_cast<AntiDebugCountermeasures*>(param);
    self->WatchdogLoop();
    return 0;
}

void AntiDebugCountermeasures::WatchdogLoop() {
    AntiDebugDetector detector;

    while (watchdog_running_) {
        auto results = detector.RunAllChecks();
        if (detector.IsDebuggerDetected()) {
            // Log the detection but don't crash - we want to continue monitoring
            // The containment module will handle the response
            EAGLE_LOG("Anti-debug watchdog: debugger detected (%u checks positive)",
                      detector.GetDetectionCount());
        }

        Sleep(watchdog_interval_ms_);
    }
}

bool AntiDebugCountermeasures::IsThreadDebugged(DWORD thread_id) {
    HANDLE hThread = OpenThread(THREAD_QUERY_INFORMATION, FALSE, thread_id);
    if (!hThread) return false;

    BOOL is_debugged = FALSE;
    CheckRemoteDebuggerPresent(hThread, &is_debugged);
    CloseHandle(hThread);

    return is_debugged != FALSE;
}

bool AntiDebugCountermeasures::AntiDump() {
    // Overwrite the PE header to prevent memory dumping
    HMODULE hModule = GetModuleHandleW(nullptr);
    if (!hModule) return false;

    DWORD old_protect;
    if (!VirtualProtect(hModule, 0x1000, PAGE_READWRITE, &old_protect)) {
        return false;
    }

    // Zero out the PE header
    SecureZeroMemory(hModule, 0x1000);

    // Restore protection
    VirtualProtect(hModule, 0x1000, old_protect, &old_protect);

    return true;
}

bool AntiDebugCountermeasures::EncryptSensitiveMemory(LPVOID data, SIZE_T size) {
    if (!data || size == 0) return false;

    // Simple XOR encryption with a rotating key
    uint8_t key[] = {0x45, 0x61, 0x67, 0x6C, 0x65}; // "Eagle"
    uint8_t* ptr = static_cast<uint8_t*>(data);

    for (SIZE_T i = 0; i < size; i++) {
        ptr[i] ^= key[i % sizeof(key)];
    }

    return true;
}

bool AntiDebugCountermeasures::DecryptSensitiveMemory(LPVOID data, SIZE_T size) {
    // XOR is its own inverse
    return EncryptSensitiveMemory(data, size);
}

bool AntiDebugCountermeasures::PatchPEBField(DWORD offset, BYTE value) {
    PEB* peb = nullptr;

#ifdef _WIN64
    peb = reinterpret_cast<PEB*>(__readgsqword(0x60));
#else
    peb = reinterpret_cast<PEB*>(__readfsword(0x30));
#endif

    if (!peb) return false;

    BYTE* field = reinterpret_cast<BYTE*>(peb) + offset;

    DWORD old_protect;
    if (!VirtualProtect(field, 1, PAGE_READWRITE, &old_protect)) {
        return false;
    }

    *field = value;

    VirtualProtect(field, 1, old_protect, &old_protect);
    return true;
}

bool AntiDebugCountermeasures::InstallExceptionHandler() {
    SetUnhandledExceptionFilter(DebugExceptionHandler);
    return true;
}

LONG WINAPI AntiDebugCountermeasures::DebugExceptionHandler(
    PEXCEPTION_POINTERS info) {
    // Check if this is a debug-related exception
    switch (info->ExceptionRecord->ExceptionCode) {
        case EXCEPTION_BREAKPOINT:
        case EXCEPTION_SINGLE_STEP:
        case EXCEPTION_GUARD_PAGE:
            // These exceptions indicate a debugger is present
            // Swallow the exception and continue
            info->ContextRecord->EFlags |= 0x10000; // TF flag
            return EXCEPTION_CONTINUE_EXECUTION;

        case STATUS_INVALID_HANDLE:
            // NtClose with invalid handle - no debugger present
            return EXCEPTION_CONTINUE_SEARCH;

        default:
            return EXCEPTION_CONTINUE_SEARCH;
    }
}

// ===========================================================================
// TimingAnalyzer implementation
// ===========================================================================

TimingAnalyzer::TimingAnalyzer()
    : sample_count_(0), threshold_(3.0), baseline_cycles_(0) {
    EstablishBaseline();
}

void TimingAnalyzer::RecordSample(const char* operation, uint64_t cycles) {
    if (sample_count_ < kMaxSamples) {
        samples_[sample_count_] = {operation, cycles, __rdtsc()};
        sample_count_++;
    }
}

bool TimingAnalyzer::AnalyzeTimingPatterns() {
    if (sample_count_ < 10) return false;

    double avg = GetAverageCycles();
    double stddev = GetStdDeviation();

    if (stddev == 0) return false;

    // Check if any sample deviates significantly from the average
    for (uint32_t i = 0; i < sample_count_; i++) {
        double deviation = std::abs(static_cast<double>(samples_[i].cycles) - avg) / stddev;
        if (deviation > threshold_) {
            return true; // Anomaly detected - possible debugger
        }
    }

    return false;
}

double TimingAnalyzer::GetAverageCycles() const {
    if (sample_count_ == 0) return 0;

    double sum = 0;
    for (uint32_t i = 0; i < sample_count_; i++) {
        sum += static_cast<double>(samples_[i].cycles);
    }
    return sum / sample_count_;
}

double TimingAnalyzer::GetStdDeviation() const {
    if (sample_count_ < 2) return 0;

    double avg = GetAverageCycles();
    double sum_sq = 0;

    for (uint32_t i = 0; i < sample_count_; i++) {
        double diff = static_cast<double>(samples_[i].cycles) - avg;
        sum_sq += diff * diff;
    }

    return std::sqrt(sum_sq / (sample_count_ - 1));
}

double TimingAnalyzer::GetMaxDeviation() const {
    double avg = GetAverageCycles();
    double max_dev = 0;

    for (uint32_t i = 0; i < sample_count_; i++) {
        double dev = std::abs(static_cast<double>(samples_[i].cycles) - avg);
        if (dev > max_dev) max_dev = dev;
    }

    return max_dev;
}

void TimingAnalyzer::EstablishBaseline() {
    // Run a series of operations to establish a timing baseline
    for (int i = 0; i < 100; i++) {
        uint64_t start = __rdtsc();
        volatile int sum = 0;
        for (int j = 0; j < 100; j++) sum += j;
        uint64_t end = __rdtsc();
        baseline_cycles_ += (end - start);
    }
    baseline_cycles_ /= 100;
}

// ===========================================================================
// anti_analysis namespace implementation
// ===========================================================================

namespace anti_analysis {

bool IsRunningUnderAnalysisTool() {
    // Check for debugger processes
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) return false;

    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);

    bool found = false;

    if (Process32FirstW(hSnapshot, &pe)) {
        do {
            // Convert to narrow string for comparison
            char name[MAX_PATH] = {};
            WideCharToMultiByte(CP_UTF8, 0, pe.szExeFile, -1,
                                name, sizeof(name), nullptr, nullptr);

            // Convert to lowercase
            for (char* p = name; *p; p++) {
                *p = static_cast<char>(tolower(*p));
            }

            for (int i = 0; kDebuggerProcesses[i] != nullptr; i++) {
                if (strstr(name, kDebuggerProcesses[i]) != nullptr) {
                    found = true;
                    break;
                }
            }
        } while (!found && Process32NextW(hSnapshot, &pe));
    }

    CloseHandle(hSnapshot);
    return found;
}

bool IsDebuggerProcessRunning(const char* process_name) {
    if (!process_name) return false;

    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) return false;

    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);

    bool found = false;

    if (Process32FirstW(hSnapshot, &pe)) {
        do {
            char name[MAX_PATH] = {};
            WideCharToMultiByte(CP_UTF8, 0, pe.szExeFile, -1,
                                name, sizeof(name), nullptr, nullptr);

            for (char* p = name; *p; p++) {
                *p = static_cast<char>(tolower(*p));
            }

            char lower_target[MAX_PATH] = {};
            strncpy(lower_target, process_name, sizeof(lower_target) - 1);
            for (char* p = lower_target; *p; p++) {
                *p = static_cast<char>(tolower(*p));
            }

            if (strstr(name, lower_target) != nullptr) {
                found = true;
                break;
            }
        } while (Process32NextW(hSnapshot, &pe));
    }

    CloseHandle(hSnapshot);
    return found;
}

bool IsDebuggerWindowPresent() {
    for (int i = 0; kDebuggerWindowClasses[i] != nullptr; i++) {
        HWND hwnd = FindWindowA(kDebuggerWindowClasses[i], nullptr);
        if (hwnd) return true;
    }
    return false;
}

bool IsDebuggerMutexPresent() {
    for (int i = 0; kDebuggerMutexes[i] != nullptr; i++) {
        SetLastError(0);
        HANDLE hMutex = OpenMutexA(SYNCHRONIZE, FALSE, kDebuggerMutexes[i]);
        if (hMutex) {
            CloseHandle(hMutex);
            return true;
        }
    }
    return false;
}

void ObfuscateString(char* str, uint8_t key) {
    if (!str) return;
    for (char* p = str; *p; p++) {
        *p ^= key;
    }
}

void DeobfuscateString(char* str, uint8_t key) {
    // XOR is its own inverse
    ObfuscateString(str, key);
}

uint32_t CalculateCRC32(const void* data, size_t size) {
    // CRC32 with standard polynomial 0xEDB88320
    static uint32_t table[256] = {};
    static bool table_initialized = false;

    if (!table_initialized) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t crc = i;
            for (int j = 0; j < 8; j++) {
                if (crc & 1)
                    crc = (crc >> 1) ^ 0xEDB88320;
                else
                    crc >>= 1;
            }
            table[i] = crc;
        }
        table_initialized = true;
    }

    uint32_t crc = 0xFFFFFFFF;
    const uint8_t* ptr = static_cast<const uint8_t*>(data);

    for (size_t i = 0; i < size; i++) {
        crc = table[(crc ^ ptr[i]) & 0xFF] ^ (crc >> 8);
    }

    return crc ^ 0xFFFFFFFF;
}

bool VerifyCodeIntegrity(LPVOID code_start, SIZE_T code_size,
                         uint32_t expected_crc) {
    uint32_t actual_crc = CalculateCRC32(code_start, code_size);
    return (actual_crc == expected_crc);
}

bool DetectCodePatch(LPVOID code_start, SIZE_T code_size,
                     const uint8_t* original_bytes, SIZE_T original_size) {
    if (!code_start || !original_bytes || original_size > code_size) {
        return false;
    }

    const uint8_t* current = static_cast<const uint8_t*>(code_start);

    for (SIZE_T i = 0; i < original_size; i++) {
        if (current[i] != original_bytes[i]) {
            return true; // Code has been modified
        }
    }

    return false;
}

void InsertJunkBytes(LPVOID code, SIZE_T size) {
    // Insert NOP-equivalent junk bytes that don't affect execution
    // This is used for anti-disassembly
    if (!code || size < 2) return;

    uint8_t* ptr = static_cast<uint8_t*>(code);

    // Common junk byte sequences that are valid x86 instructions
    // but confuse disassemblers
    uint8_t junk_sequences[][4] = {
        {0x90, 0x90, 0x90, 0x90}, // NOP NOP NOP NOP
        {0xEB, 0x00, 0x90, 0x00}, // JMP +1, NOP
        {0x26, 0x2E, 0x36, 0x3E}, // Segment prefix bytes
    };

    // This is a simplified implementation - in practice, you'd need
    // to be much more careful about where you insert these
}

void InsertConditionalBranch(LPVOID code, SIZE_T size) {
    // Insert a conditional branch that always goes the same way
    // but confuses static analysis
    if (!code || size < 6) return;

    // Example: TEST EAX, EAX; JZ +2; JMP +3
    // This always falls through but looks suspicious to disassemblers
}

} // namespace anti_analysis

} // namespace eagle
