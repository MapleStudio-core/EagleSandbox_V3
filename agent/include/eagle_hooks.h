// eagle_hooks.h - Comprehensive API hooking for EagleSandbox agent
//
// Hooks critical Windows APIs to monitor and intercept file operations,
// registry operations, process operations, network operations, and
// cryptographic operations. Provides inline hooking with IAT/EAT support.
//
// SECURITY: This is a DEFENSIVE monitoring module.
#pragma once

#ifndef EAGLE_HOOKS_H_
#define EAGLE_HOOKS_H_

#include <Windows.h>
#include <cstdint>
#include <string>
#include <vector>
#include <unordered_map>
#include <mutex>
#include <functional>

namespace eagle {

// ---------------------------------------------------------------------------
// Hook types
// ---------------------------------------------------------------------------

enum class HookType : uint32_t {
    kInline = 0,        // Inline patching (JMP to trampoline)
    kIAT,               // Import Address Table
    kEAT,               // Export Address Table
    kVTable,            // Virtual function table
    kSSDT,              // System Service Descriptor Table (kernel)
};

// Hook target category
enum class HookCategory : uint32_t {
    kFileSystem = 0,
    kRegistry,
    kProcess,
    kThread,
    kMemory,
    kNetwork,
    kCrypto,
    kSecurity,
    kClipboard,
    kWindow,
    kDevice,
    kService,
    kSync,
    kDebug,
    kLast,
};

// ---------------------------------------------------------------------------
// Hook record
// ---------------------------------------------------------------------------

struct HookRecord {
    std::string     name;           // Hook name (e.g., "NtCreateFile")
    std::string     module;         // Module name (e.g., "ntdll.dll")
    HookType        type;
    HookCategory    category;
    void*           original_func;  // Original function pointer
    void*           hook_func;      // Our hook function
    void*           trampoline;     // Trampoline for calling original
    uint8_t         original_bytes[16]; // Saved original bytes
    size_t          patch_size;     // Number of bytes patched
    bool            active;
    uint64_t        call_count;     // Number of times called
    uint64_t        total_time_ns;  // Total time spent in hook

    HookRecord() : type(HookType::kInline), category(HookCategory::kFileSystem),
                   original_func(nullptr), hook_func(nullptr),
                   trampoline(nullptr), patch_size(0), active(false),
                   call_count(0), total_time_ns(0) {
        memset(original_bytes, 0, sizeof(original_bytes));
    }
};

// ---------------------------------------------------------------------------
// Hook callback types
// ---------------------------------------------------------------------------

// Pre-call callback: called before the original function
// Return true to allow the call, false to block it
using PreCallCallback = std::function<bool(const std::string& api_name,
                                           void** args)>;

// Post-call callback: called after the original function
using PostCallCallback = std::function<void(const std::string& api_name,
                                            void* return_value,
                                            void** args)>;

// ---------------------------------------------------------------------------
// HookManager class
// ---------------------------------------------------------------------------

class HookManager {
public:
    HookManager();
    ~HookManager();

    // Initialize the hook manager
    bool Initialize();

    // Install hooks
    bool InstallInlineHook(const char* module, const char* function,
                           void* hook_func, HookCategory category);
    bool InstallIATHook(const char* module, const char* target_module,
                        const char* function, void* hook_func);
    bool InstallEATHook(const char* module, const char* function,
                        void* hook_func);

    // Remove hooks
    bool RemoveHook(const std::string& name);
    bool RemoveAllHooks();

    // Check hook integrity
    struct HookIntegrityResult {
        std::string hook_name;
        bool        intact;
        bool        was_unhooked;
        std::string details;
    };
    std::vector<HookIntegrityResult> CheckHookIntegrity() const;

    // Re-install hooks that were removed
    int ReinstallBrokenHooks();

    // Get hook information
    const HookRecord* GetHook(const std::string& name) const;
    std::vector<HookRecord> GetAllHooks() const;
    std::vector<HookRecord> GetHooksByCategory(HookCategory category) const;

    // Statistics
    struct HookStats {
        uint32_t total_hooks;
        uint32_t active_hooks;
        uint32_t broken_hooks;
        uint64_t total_calls;
        std::unordered_map<std::string, uint64_t> calls_per_hook;
    };
    HookStats GetStats() const;

    // Register callbacks
    void RegisterPreCall(PreCallCallback callback);
    void RegisterPostCall(PostCallCallback callback);

    // Enable/disable hooks
    void EnableHook(const std::string& name);
    void DisableHook(const std::string& name);
    void EnableAllHooks();
    void DisableAllHooks();

private:
    mutable std::mutex mutex_;
    std::vector<HookRecord> hooks_;
    std::vector<PreCallCallback> pre_callbacks_;
    std::vector<PostCallCallback> post_callbacks_;
    bool initialized_;

    // Internal helpers
    void* ResolveFunction(const char* module, const char* function) const;
    bool PatchMemory(void* address, const void* data, size_t size);
    bool RestoreMemory(void* address, const void* original, size_t size);
    void* AllocateTrampoline(void* target);
    void FreeTrampoline(void* trampoline);
    size_t CalculatePatchSize(void* function);
    bool MakeWritable(void* address, size_t size);
    bool RestoreProtection(void* address, size_t size, DWORD old_protect);
};

// ---------------------------------------------------------------------------
// Pre-defined hook targets
// ---------------------------------------------------------------------------

namespace hooks {

// File system hooks
struct FileSystemHooks {
    // NtCreateFile
    static NTSTATUS NTAPI Hook_NtCreateFile(
        PHANDLE FileHandle, ACCESS_MASK DesiredAccess,
        POBJECT_ATTRIBUTES ObjectAttributes, PIO_STATUS_BLOCK IoStatusBlock,
        PLARGE_INTEGER AllocationSize, ULONG FileAttributes,
        ULONG ShareAccess, ULONG CreateDisposition,
        ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength);

    // NtOpenFile
    static NTSTATUS NTAPI Hook_NtOpenFile(
        PHANDLE FileHandle, ACCESS_MASK DesiredAccess,
        POBJECT_ATTRIBUTES ObjectAttributes, PIO_STATUS_BLOCK IoStatusBlock,
        ULONG ShareAccess, ULONG OpenOptions);

    // NtReadFile
    static NTSTATUS NTAPI Hook_NtReadFile(
        HANDLE FileHandle, HANDLE Event,
        PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
        PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer,
        ULONG Length, PLARGE_INTEGER ByteOffset, PULONG Key);

    // NtWriteFile
    static NTSTATUS NTAPI Hook_NtWriteFile(
        HANDLE FileHandle, HANDLE Event,
        PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
        PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer,
        ULONG Length, PLARGE_INTEGER ByteOffset, PULONG Key);

    // NtDeleteFile
    static NTSTATUS NTAPI Hook_NtDeleteFile(
        POBJECT_ATTRIBUTES ObjectAttributes);

    // NtSetInformationFile
    static NTSTATUS NTAPI Hook_NtSetInformationFile(
        HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock,
        PVOID FileInformation, ULONG Length,
        ULONG FileInformationClass);

    // NtQueryDirectoryFile
    static NTSTATUS NTAPI Hook_NtQueryDirectoryFile(
        HANDLE FileHandle, HANDLE Event,
        PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
        PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation,
        ULONG Length, ULONG FileInformationClass,
        BOOLEAN ReturnSingleEntry, PUNICODE_STRING FileName,
        BOOLEAN RestartScan);

    // CreateFileW / CreateFileA
    static HANDLE WINAPI Hook_CreateFileW(
        LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
        LPSECURITY_ATTRIBUTES lpSecurityAttributes,
        DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes,
        HANDLE hTemplateFile);

    // DeleteFileW
    static BOOL WINAPI Hook_DeleteFileW(LPCWSTR lpFileName);

    // CopyFileW
    static BOOL WINAPI Hook_CopyFileW(LPCWSTR lpExistingFileName,
                                       LPCWSTR lpNewFileName,
                                       BOOL bFailIfExists);

    // MoveFileW / MoveFileExW
    static BOOL WINAPI Hook_MoveFileW(LPCWSTR lpExistingFileName,
                                       LPCWSTR lpNewFileName);
    static BOOL WINAPI Hook_MoveFileExW(LPCWSTR lpExistingFileName,
                                         LPCWSTR lpNewFileName,
                                         DWORD dwFlags);
};

// Registry hooks
struct RegistryHooks {
    // NtCreateKey
    static NTSTATUS NTAPI Hook_NtCreateKey(
        PHANDLE KeyHandle, ACCESS_MASK DesiredAccess,
        POBJECT_ATTRIBUTES ObjectAttributes, ULONG TitleIndex,
        PUNICODE_STRING Class, ULONG CreateOptions, PULONG Disposition);

    // NtOpenKey
    static NTSTATUS NTAPI Hook_NtOpenKey(
        PHANDLE KeyHandle, ACCESS_MASK DesiredAccess,
        POBJECT_ATTRIBUTES ObjectAttributes);

    // NtSetValueKey
    static NTSTATUS NTAPI Hook_NtSetValueKey(
        HANDLE KeyHandle, PUNICODE_STRING ValueName,
        ULONG TitleIndex, ULONG Type, PVOID Data, ULONG DataSize);

    // NtDeleteKey
    static NTSTATUS NTAPI Hook_NtDeleteKey(HANDLE KeyHandle);

    // NtDeleteValueKey
    static NTSTATUS NTAPI Hook_NtDeleteValueKey(
        HANDLE KeyHandle, PUNICODE_STRING ValueName);

    // NtQueryValueKey
    static NTSTATUS NTAPI Hook_NtQueryValueKey(
        HANDLE KeyHandle, PUNICODE_STRING ValueName,
        ULONG KeyValueInformationClass, PVOID KeyValueInformation,
        ULONG Length, PULONG ResultLength);

    // RegCreateKeyExW
    static LONG WINAPI Hook_RegCreateKeyExW(
        HKEY hKey, LPCWSTR lpSubKey, DWORD Reserved, LPWSTR lpClass,
        DWORD dwOptions, REGSAM samDesired,
        LPSECURITY_ATTRIBUTES lpSecurityAttributes,
        PHKEY phkResult, LPDWORD lpdwDisposition);

    // RegSetValueExW
    static LONG WINAPI Hook_RegSetValueExW(
        HKEY hKey, LPCWSTR lpValueName, DWORD Reserved,
        DWORD dwType, const BYTE* lpData, DWORD cbData);

    // RegDeleteKeyW / RegDeleteValueW
    static LONG WINAPI Hook_RegDeleteKeyW(HKEY hKey, LPCWSTR lpSubKey);
    static LONG WINAPI Hook_RegDeleteValueW(HKEY hKey, LPCWSTR lpValueName);
};

// Process/Thread hooks
struct ProcessHooks {
    // NtCreateProcess / NtCreateProcessEx
    static NTSTATUS NTAPI Hook_NtCreateProcessEx(
        PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess,
        POBJECT_ATTRIBUTES ObjectAttributes, HANDLE ParentProcess,
        ULONG Flags, HANDLE SectionHandle, HANDLE DebugPort,
        HANDLE ExceptionPort, ULONG JobMemberLevel);

    // NtCreateUserProcess
    static NTSTATUS NTAPI Hook_NtCreateUserProcess(
        PHANDLE ProcessHandle, PHANDLE ThreadHandle,
        ACCESS_MASK ProcessDesiredAccess, ACCESS_MASK ThreadDesiredAccess,
        PVOID ProcessObjectAttributes, PVOID ThreadObjectAttributes,
        ULONG ProcessFlags, ULONG ThreadFlags,
        PVOID ProcessParameters, PVOID CreateInfo, PVOID AttributeList);

    // NtOpenProcess
    static NTSTATUS NTAPI Hook_NtOpenProcess(
        PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess,
        POBJECT_ATTRIBUTES ObjectAttributes, PCLIENT_ID ClientId);

    // NtTerminateProcess
    static NTSTATUS NTAPI Hook_NtTerminateProcess(
        HANDLE ProcessHandle, LONG ExitStatus);

    // NtAllocateVirtualMemory
    static NTSTATUS NTAPI Hook_NtAllocateVirtualMemory(
        HANDLE ProcessHandle, PVOID* BaseAddress, ULONG_PTR ZeroBits,
        PSIZE_T RegionSize, ULONG AllocationType, ULONG Protect);

    // NtWriteVirtualMemory
    static NTSTATUS NTAPI Hook_NtWriteVirtualMemory(
        HANDLE ProcessHandle, PVOID BaseAddress,
        PVOID Buffer, SIZE_T NumberOfBytesToWrite,
        PSIZE_T NumberOfBytesWritten);

    // NtProtectVirtualMemory
    static NTSTATUS NTAPI Hook_NtProtectVirtualMemory(
        HANDLE ProcessHandle, PVOID* BaseAddress,
        PSIZE_T RegionSize, ULONG NewProtect, PULONG OldProtect);

    // NtCreateThreadEx
    static NTSTATUS NTAPI Hook_NtCreateThreadEx(
        PHANDLE ThreadHandle, ACCESS_MASK DesiredAccess,
        PVOID ObjectAttributes, HANDLE ProcessHandle,
        PVOID StartRoutine, PVOID Argument,
        ULONG CreateFlags, ULONG_PTR ZeroBits,
        SIZE_T StackSize, SIZE_T MaximumStackSize,
        PVOID AttributeList);

    // NtQueueApcThread
    static NTSTATUS NTAPI Hook_NtQueueApcThread(
        HANDLE ThreadHandle, PIO_APC_ROUTINE ApcRoutine,
        PVOID ApcRoutineContext, PIO_STATUS_BLOCK ApcStatusBlock,
        ULONG ApcReserved);

    // CreateProcessInternalW
    static BOOL WINAPI Hook_CreateProcessInternalW(
        HANDLE hToken, LPCWSTR lpApplicationName,
        LPWSTR lpCommandLine, LPSECURITY_ATTRIBUTES lpProcessAttributes,
        LPSECURITY_ATTRIBUTES lpThreadAttributes, BOOL bInheritHandles,
        DWORD dwCreationFlags, LPVOID lpEnvironment,
        LPCWSTR lpCurrentDirectory, LPSTARTUPINFOW lpStartupInfo,
        LPPROCESS_INFORMATION lpProcessInformation,
        PHANDLE hNewToken);

    // VirtualAllocEx
    static LPVOID WINAPI Hook_VirtualAllocEx(
        HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize,
        DWORD flAllocationType, DWORD flProtect);

    // WriteProcessMemory
    static BOOL WINAPI Hook_WriteProcessMemory(
        HANDLE hProcess, LPVOID lpBaseAddress,
        LPCVOID lpBuffer, SIZE_T nSize,
        SIZE_T* lpNumberOfBytesWritten);

    // CreateRemoteThread
    static HANDLE WINAPI Hook_CreateRemoteThread(
        HANDLE hProcess, LPSECURITY_ATTRIBUTES lpThreadAttributes,
        SIZE_T dwStackSize, LPTHREAD_START_ROUTINE lpStartAddress,
        LPVOID lpParameter, DWORD dwCreationFlags, LPDWORD lpThreadId);
};

// Network hooks
struct NetworkHooks {
    // WSASocketW
    static SOCKET WSAAPI Hook_WSASocketW(
        int af, int type, int protocol,
        LPWSAPROTOCOL_INFOW lpProtocolInfo,
        GROUP g, DWORD dwFlags);

    // connect
    static int WSAAPI Hook_connect(
        SOCKET s, const struct sockaddr* name, int namelen);

    // send / recv
    static int WSAAPI Hook_send(SOCKET s, const char* buf, int len, int flags);
    static int WSAAPI Hook_recv(SOCKET s, char* buf, int len, int flags);

    // WSASend / WSARecv
    static int WSAAPI Hook_WSASend(
        SOCKET s, LPWSABUF lpBuffers, DWORD dwBufferCount,
        LPDWORD lpNumberOfBytesSent, DWORD dwFlags,
        LPWSAOVERLAPPED lpOverlapped,
        LPWSAOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine);

    // getaddrinfo
    static int WSAAPI Hook_getaddrinfo(
        PCSTR pNodeName, PCSTR pServiceName,
        const ADDRINFOA* pHints, PADDRINFOA* ppResult);

    // DNS query hooks
    static DWORD WINAPI Hook_DnsQuery_A(
        PCSTR pszName, WORD wType, DWORD Options,
        PVOID pExtra, PVOID* ppQueryResults, PVOID* pReserved);
    static DWORD WINAPI Hook_DnsQuery_W(
        PCWSTR pszName, WORD wType, DWORD Options,
        PVOID pExtra, PVOID* ppQueryResults, PVOID* pReserved);
};

// Security hooks
struct SecurityHooks {
    // NtOpenProcessToken
    static NTSTATUS NTAPI Hook_NtOpenProcessToken(
        HANDLE ProcessHandle, ACCESS_MASK DesiredAccess,
        PHANDLE TokenHandle);

    // NtAdjustPrivilegesToken
    static NTSTATUS NTAPI Hook_NtAdjustPrivilegesToken(
        HANDLE TokenHandle, BOOLEAN DisableAllPrivileges,
        PTOKEN_PRIVILEGES NewState, ULONG BufferLength,
        PTOKEN_PRIVILEGES PreviousState, PULONG ReturnLength);

    // NtDuplicateToken
    static NTSTATUS NTAPI Hook_NtDuplicateToken(
        HANDLE ExistingTokenHandle, ACCESS_MASK DesiredAccess,
        POBJECT_ATTRIBUTES ObjectAttributes, BOOLEAN EffectiveOnly,
        TOKEN_TYPE TokenType, PHANDLE NewTokenHandle);

    // NtImpersonateThread
    static NTSTATUS NTAPI Hook_NtImpersonateThread(
        HANDLE ThreadHandle, HANDLE ThreadToImpersonate,
        PSECURITY_QUALITY_OF_SERVICE SecurityQualityOfService);

    // CryptEncrypt / CryptDecrypt
    static BOOL WINAPI Hook_CryptEncrypt(
        HCRYPTKEY hKey, HCRYPTHASH hHash, BOOL Final,
        DWORD dwFlags, BYTE* pbData, DWORD* pdwDataLen, DWORD dwBufLen);
    static BOOL WINAPI Hook_CryptDecrypt(
        HCRYPTKEY hKey, HCRYPTHASH hHash, BOOL Final,
        DWORD dwFlags, BYTE* pbData, DWORD* pdwDataLen);

    // BCryptEncrypt / BCryptDecrypt
    static NTSTATUS WINAPI Hook_BCryptEncrypt(
        BCRYPT_KEY_HANDLE hKey, PUCHAR pbInput, ULONG cbInput,
        VOID* pPaddingInfo, PUCHAR pbIV, ULONG cbIV,
        PUCHAR pbOutput, ULONG cbOutput, PULONG pcbResult, ULONG dwFlags);
    static NTSTATUS WINAPI Hook_BCryptDecrypt(
        BCRYPT_KEY_HANDLE hKey, PUCHAR pbInput, ULONG cbInput,
        VOID* pPaddingInfo, PUCHAR pbIV, ULONG cbIV,
        PUCHAR pbOutput, ULONG cbOutput, PULONG pcbResult, ULONG dwFlags);
};

} // namespace hooks

} // namespace eagle

#endif // EAGLE_HOOKS_H_
