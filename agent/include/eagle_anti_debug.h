// eagle_anti_debug.h - Anti-debugging detection and countermeasures
//
// This module detects when the sandbox agent itself is being debugged
// or analyzed, and implements countermeasures to prevent analysis tools
// from interfering with the sandbox's monitoring capabilities.
//
// SECURITY: This is a DEFENSIVE module protecting the sandbox agent.
#pragma once

#ifndef EAGLE_ANTI_DEBUG_H_
#define EAGLE_ANTI_DEBUG_H_

#include <Windows.h>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace eagle {

// ---------------------------------------------------------------------------
// Anti-debug detection types
// ---------------------------------------------------------------------------

enum class DebugCheckType : uint32_t {
    kIsDebuggerPresent = 0,
    kNtQueryInformationProcess,
    kProcess32FirstNext,
    kCheckRemoteDebugger,
    kDebugBreak,
    kOutputDebugString,
    kNtClose,
    kBlockInput,
    kNtSetInformationThread,
    kProcessDebuggerFlags,
    kHardwareBreakpoints,
    kTimingCheck,
    kPEBBeingDebugged,
    kPEBNTGlobalFlag,
    kHeapFlags,
    kSelfModifyingCode,
    kInterrupt3,
    kPrefixHop,
    kTLSCallbacks,
    kNtQueryObject,
    kSetHandleInformation,
    kCloseHandle,
    kUnhandledExceptionFilter,
    kSharedUserData,
    kLast,
};

// Result of a single anti-debug check
struct DebugCheckResult {
    DebugCheckType type;
    bool            detected;     // true = debugger/analysis tool detected
    uint32_t        detail;       // additional detail value
    const char*     description;  // human-readable description
};

// ---------------------------------------------------------------------------
// Anti-debug detector class
// ---------------------------------------------------------------------------

class AntiDebugDetector {
public:
    AntiDebugDetector();
    ~AntiDebugDetector();

    // Run all anti-debug checks and return results
    std::vector<DebugCheckResult> RunAllChecks();

    // Individual checks
    bool CheckIsDebuggerPresent();
    bool CheckNtQueryInformationProcess(HANDLE process = nullptr);
    bool CheckProcess32(HANDLE snapshot = INVALID_HANDLE_VALUE);
    bool CheckRemoteDebugger(HANDLE process = nullptr);
    bool CheckNtClose();
    bool CheckDebugFlags();
    bool CheckHardwareBreakpoints();
    bool CheckTiming(uint32_t threshold_ms = 100);
    bool CheckPEBBeingDebugged();
    bool CheckPEBNTGlobalFlag();
    bool CheckHeapFlags();
    bool CheckTLSCallbacks();
    bool CheckNtQueryObject();
    bool CheckUnhandledExceptionFilter();
    bool CheckSharedUserDataKUSER_SHARED_DATA();
    bool CheckSetHandleInformation();
    bool CheckCloseHandleException();

    // Get overall assessment
    bool IsDebuggerDetected() const { return debugger_detected_; }
    uint32_t GetDetectionCount() const { return detection_count_; }

private:
    bool     debugger_detected_;
    uint32_t detection_count_;
    std::vector<DebugCheckResult> results_;

    // Internal helpers
    bool ResolveNtFunctions();
    uint64_t GetTimestampCounter();
    void RunTimingCheck(uint32_t iterations);

    // Function pointers for dynamically resolved NT APIs
    using NtQueryInformationProcessFn = LONG(__stdcall*)(
        HANDLE, ULONG, PVOID, ULONG, PULONG);
    using NtSetInformationThreadFn = LONG(__stdcall*)(
        HANDLE, ULONG, PVOID, ULONG);
    using NtCloseFn = LONG(__stdcall*)(HANDLE);
    using NtQueryObjectFn = LONG(__stdcall*)(
        HANDLE, ULONG, PVOID, ULONG, PULONG);
    using NtQuerySystemInformationFn = LONG(__stdcall*)(
        ULONG, PVOID, ULONG, PULONG);

    NtQueryInformationProcessFn     pNtQueryInformationProcess_;
    NtSetInformationThreadFn        pNtSetInformationThread_;
    NtCloseFn                       pNtClose_;
    NtQueryObjectFn                 pNtQueryObject_;
    NtQuerySystemInformationFn      pNtQuerySystemInformation_;
};

// ---------------------------------------------------------------------------
// Anti-debug countermeasures
// ---------------------------------------------------------------------------

class AntiDebugCountermeasures {
public:
    AntiDebugCountermeasures();
    ~AntiDebugCountermeasures();

    // Initialize countermeasures
    bool Initialize();

    // Remove hardware breakpoints from all threads
    bool RemoveHardwareBreakpoints();

    // Patch PEB.BeingDebugged to hide from basic checks
    bool HidePEBDebuggerFlag();

    // Hide from NtQueryInformationProcess
    bool PatchProcessDebugPort();

    // Hide from NtQueryObject (handle-based detection)
    bool HideDebugHandles();

    // Remove software breakpoints (INT3) from monitored memory
    uint32_t RemoveSoftwareBreakpoints(LPVOID start, SIZE_T size);

    // Monitor for new debuggers attaching
    void StartDebuggerWatchdog(uint32_t interval_ms = 500);
    void StopDebuggerWatchdog();

    // Check if a specific thread is being debugged
    bool IsThreadDebugged(DWORD thread_id);

    // Anti-dump: protect against memory dumping
    bool AntiDump();

    // Encrypt sensitive data in memory
    bool EncryptSensitiveMemory(LPVOID data, SIZE_T size);
    bool DecryptSensitiveMemory(LPVOID data, SIZE_T size);

    // Get current status
    bool IsActive() const { return active_; }

private:
    bool     active_;
    HANDLE   watchdog_thread_;
    uint32_t watchdog_interval_ms_;
    volatile bool watchdog_running_;

    // Watchdog thread function
    static DWORD WINAPI WatchdogThread(LPVOID param);
    void WatchdogLoop();

    // Internal helpers
    bool PatchPEBField(DWORD offset, BYTE value);
    bool InstallExceptionHandler();
    static LONG WINAPI DebugExceptionHandler(PEXCEPTION_POINTERS info);
};

// ---------------------------------------------------------------------------
// Debugger detection via timing analysis
// ---------------------------------------------------------------------------

class TimingAnalyzer {
public:
    TimingAnalyzer();

    // Record a timing sample
    void RecordSample(const char* operation, uint64_t cycles);

    // Analyze timing patterns for debugger detection
    bool AnalyzeTimingPatterns();

    // Get statistics
    double GetAverageCycles() const;
    double GetStdDeviation() const;
    double GetMaxDeviation() const;
    uint32_t GetSampleCount() const { return sample_count_; }

    // Threshold for anomaly detection (in standard deviations)
    void SetThreshold(double threshold) { threshold_ = threshold; }

private:
    struct TimingSample {
        const char* operation;
        uint64_t    cycles;
        uint64_t    timestamp;
    };

    static const uint32_t kMaxSamples = 1024;
    TimingSample samples_[kMaxSamples];
    uint32_t     sample_count_;
    double       threshold_;
    uint64_t     baseline_cycles_;

    void EstablishBaseline();
};

// ---------------------------------------------------------------------------
// Anti-analysis utilities
// ---------------------------------------------------------------------------

namespace anti_analysis {

// Check if running under common analysis tools
bool IsRunningUnderAnalysisTool();

// Check for common debugger processes
bool IsDebuggerProcessRunning(const char* process_name);

// List of known debugger/analysis tool process names
const char* const kDebuggerProcesses[] = {
    "x64dbg.exe", "x32dbg.exe", "ollydbg.exe",
    "windbg.exe", "ida64.exe", "ida.exe",
    "immunitydebugger.exe", "cheatengine.exe",
    "processhacker.exe", "procexp.exe", "procexp64.exe",
    "filemon.exe", "regmon.exe", "procmon.exe",
    "wireshark.exe", "fiddler.exe", "tcpview.exe",
    "apimonitor.exe", "rohitab.exe",
    "cuckoo.exe", "cuckoomon.exe",
    "joe.exe", "sandboxie.exe",
    "vboxservice.exe", "vmtoolsd.exe",
    "qemu-ga.exe", "snare.exe",
    "dumpcap.exe", "netmon.exe",
    "autoruns.exe", "autorunsc.exe",
    "sysinspector.exe", "combait.exe",
    nullptr
};

// Check for known debugger window classes
bool IsDebuggerWindowPresent();

const char* const kDebuggerWindowClasses[] = {
    "OLLYDBG", "WinDbgFrame", "IDA View",
    "x64dbg", "x32dbg", "Qt5QWindowIcon",
    "CheatEngine", "ProcessHacker",
    "PROCEXPL", "FileMonitor",
    nullptr
};

// Check for common debugger mutexes
bool IsDebuggerMutexPresent();

const char* const kDebuggerMutexes[] = {
    "OLLYDBG", "WinDbgFrame",
    "Global\\__x64dbg__",
    "Global\\__x32dbg__",
    "Global\\IDA_DEBUG_MUTEX",
    "Global\\CheatEngineDebug",
    nullptr
};

// Obfuscate a string at runtime (XOR encryption)
void ObfuscateString(char* str, uint8_t key);
void DeobfuscateString(char* str, uint8_t key);

// Calculate CRC32 of a memory region
uint32_t CalculateCRC32(const void* data, size_t size);

// Verify code integrity of a memory region
bool VerifyCodeIntegrity(LPVOID code_start, SIZE_T code_size,
                         uint32_t expected_crc);

// Detect if code has been patched (breakpoints, hooks)
bool DetectCodePatch(LPVOID code_start, SIZE_T code_size,
                     const uint8_t* original_bytes, SIZE_T original_size);

// Anti-disassembly techniques
void InsertJunkBytes(LPVOID code, SIZE_T size);
void InsertConditionalBranch(LPVOID code, SIZE_T size);

} // namespace anti_analysis

} // namespace eagle

#endif // EAGLE_ANTI_DEBUG_H_
