// eagle_spoof.cpp - original implementation of environment spoofing.
//
// ORIGINAL CODE. The agent intercepts four families of identification APIs
// that are routinely abused for sandbox / virtualization detection and answers
// them with the benign profile values. See eagle_spoof.h for the compliance
// note.
#define _WIN32_WINNT 0x0601
#include "eagle_spoof.h"
#include "eagle_hook.h"

#include <iphlpapi.h>
#include <cstring>
#include <cwchar>
#include <cstdlib>
#include <cstdio>

#pragma comment(lib, "iphlpapi")

namespace eagle {
namespace {

// ---------------------------------------------------------------------------
// spoof state (set once by InstallSpoofing)
// ---------------------------------------------------------------------------
bool g_enabled = false;
const wchar_t* g_hostname = nullptr;
size_t g_hostname_len = 0;
unsigned char g_mac[6] = {0};
bool g_mac_valid = false;
DWORD g_cpus = 0;
bool g_mouse = true;

// ---------------------------------------------------------------------------
// GetComputerNameExW -> report the profiled hostname
// ---------------------------------------------------------------------------
typedef BOOL(WINAPI* FnGetComputerNameExW)(COMPUTER_NAME_FORMAT, LPWSTR, LPDWORD);
FnGetComputerNameExW g_realGetComputerNameExW = nullptr;

BOOL WINAPI detour_GetComputerNameExW(COMPUTER_NAME_FORMAT NameType,
                                       LPWSTR lpBuffer, LPDWORD lpnSize) {
    if (g_enabled && g_hostname &&
        (NameType == ComputerNameNetBIOS || NameType == ComputerNameDnsHostname ||
         NameType == ComputerNamePhysicalNetBIOS ||
         NameType == ComputerNamePhysicalDnsHostname)) {
        if (!lpnSize) return FALSE;
        size_t need = g_hostname_len + 1;  // include NUL
        if (!lpBuffer || *lpnSize < (DWORD)need) {
            *lpnSize = (DWORD)need;
            SetLastError(ERROR_MORE_DATA);
            return FALSE;
        }
        wcsncpy(lpBuffer, g_hostname, g_hostname_len);
        lpBuffer[g_hostname_len] = L'\0';
        *lpnSize = (DWORD)g_hostname_len;
        return TRUE;
    }
    return g_realGetComputerNameExW(NameType, lpBuffer, lpnSize);
}

// ---------------------------------------------------------------------------
// GetNativeSystemInfo -> report the profiled logical-processor count
// ---------------------------------------------------------------------------
typedef VOID(WINAPI* FnGetNativeSystemInfo)(LPSYSTEM_INFO);
FnGetNativeSystemInfo g_realGetNativeSystemInfo = nullptr;

VOID WINAPI detour_GetNativeSystemInfo(LPSYSTEM_INFO lpSystemInfo) {
    g_realGetNativeSystemInfo(lpSystemInfo);
    if (g_enabled && lpSystemInfo && g_cpus > 0) {
        lpSystemInfo->dwNumberOfProcessors = g_cpus;
        lpSystemInfo->dwActiveProcessorMask =
            (g_cpus >= 64) ? ~0ull : ((1ull << g_cpus) - 1);
    }
}

// Also cover GetSystemInfo for completeness.
typedef VOID(WINAPI* FnGetSystemInfo)(LPSYSTEM_INFO);
FnGetSystemInfo g_realGetSystemInfo = nullptr;

VOID WINAPI detour_GetSystemInfo(LPSYSTEM_INFO lpSystemInfo) {
    g_realGetSystemInfo(lpSystemInfo);
    if (g_enabled && lpSystemInfo && g_cpus > 0) {
        lpSystemInfo->dwNumberOfProcessors = g_cpus;
        lpSystemInfo->dwActiveProcessorMask =
            (g_cpus >= 64) ? ~0ull : ((1ull << g_cpus) - 1);
    }
}

// ---------------------------------------------------------------------------
// GetSystemMetrics -> report a present mouse / real screen facts
// ---------------------------------------------------------------------------
typedef int(WINAPI* FnGetSystemMetrics)(int);
FnGetSystemMetrics g_realGetSystemMetrics = nullptr;

int WINAPI detour_GetSystemMetrics(int nIndex) {
    if (g_enabled) {
        if (nIndex == SM_MOUSEPRESENT) return g_mouse ? 1 : 0;
        if (nIndex == SM_CMOUSEBUTTONS) return g_mouse ? 2 : 0;
        if (nIndex == SM_SWAPBUTTON) return 0;
    }
    return g_realGetSystemMetrics(nIndex);
}

// ---------------------------------------------------------------------------
// GetAdaptersInfo -> overwrite the MAC with the consumer-OUI address
// ---------------------------------------------------------------------------
typedef DWORD(WINAPI* FnGetAdaptersInfo)(PIP_ADAPTER_INFO, PULONG);
FnGetAdaptersInfo g_realGetAdaptersInfo = nullptr;

DWORD WINAPI detour_GetAdaptersInfo(PIP_ADAPTER_INFO pAdapterInfo,
                                    PULONG pOutBufLen) {
    DWORD r = g_realGetAdaptersInfo(pAdapterInfo, pOutBufLen);
    if (g_enabled && g_mac_valid && r == ERROR_SUCCESS && pAdapterInfo) {
        for (PIP_ADAPTER_INFO a = pAdapterInfo; a; a = a->Next) {
            if (a->AddressLength >= 6) {
                memcpy(a->Address, g_mac, 6);
            }
        }
    }
    return r;
}

// ---------------------------------------------------------------------------
// GetVolumeInformationW -> overwrite the volume serial with a benign value
// ---------------------------------------------------------------------------
typedef BOOL (WINAPI* FnGetVolumeInformationW)(LPCWSTR, LPWSTR, DWORD, LPDWORD,
                                              LPDWORD, LPDWORD, LPWSTR, DWORD);
FnGetVolumeInformationW g_realGetVolumeInformationW = nullptr;

BOOL WINAPI detour_GetVolumeInformationW(LPCWSTR lpRootPathName,
                                        LPWSTR lpVolumeNameBuffer,
                                        DWORD nVolumeNameSize,
                                        LPDWORD lpVolumeSerialNumber,
                                        LPDWORD lpMaximumComponentLength,
                                        LPDWORD lpFileSystemFlags,
                                        LPWSTR lpFileSystemNameBuffer,
                                        DWORD nFileSystemNameSize) {
    BOOL r = g_realGetVolumeInformationW(lpRootPathName, lpVolumeNameBuffer,
                                        nVolumeNameSize, lpVolumeSerialNumber,
                                        lpMaximumComponentLength, lpFileSystemFlags,
                                        lpFileSystemNameBuffer, nFileSystemNameSize);
    // Never leak the real disk serial (a classic virtualization / host
    // identifier tell). Replace it with a benign, deterministic value.
    if (g_enabled && lpVolumeSerialNumber) {
        *lpVolumeSerialNumber = 0x1A2B3C4D;
    }
    return r;
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------
bool parse_mac(const char* s, unsigned char out[6]) {
    if (!s) return false;
    unsigned v[6] = {0};
    int n = 0;
    const char* p = s;
    while (*p && n < 6) {
        // skip separators
        if (*p == '-' || *p == ':' || *p == '.') { p++; continue; }
        if (sscanf(p, "%2x", &v[n]) == 1) {
            out[n] = (unsigned char)v[n];
            n++;
            p += 2;
        } else {
            return false;
        }
    }
    return n == 6;
}

// ---------------------------------------------------------------------------
// time fuzzing: collapse long sleeps and offset the reported uptime so that
// time-based sandbox evasion (sleep-to-outwait-analysis, fresh-boot checks)
// fails. This is the agent-side realization of the evasion-engine detection
// EAGLE-EV-005 (extended sleep). It is original code.
// ---------------------------------------------------------------------------
bool g_time_fuzz = false;
DWORD g_sleep_threshold = 0;       // ms; sleeps >= this are collapsed
LONGLONG g_uptime_offset_ms = 0;   // reported boot offset

DWORD g_real_boot_tick = 0;        // real GetTickCount() sampled at install

typedef void (WINAPI* FnSleep)(DWORD);
FnSleep g_realSleep = nullptr;
void WINAPI detour_Sleep(DWORD dwMilliseconds) {
    if (g_time_fuzz && g_sleep_threshold > 0 && dwMilliseconds >= g_sleep_threshold) {
        // Collapse the long sleep: return immediately. Short sleeps (including
        // the agent's own 15 s flush poll) pass through untouched.
        return;
    }
    g_realSleep(dwMilliseconds);
}

typedef DWORD (WINAPI* FnSleepEx)(DWORD, BOOL);
FnSleepEx g_realSleepEx = nullptr;
DWORD WINAPI detour_SleepEx(DWORD dwMilliseconds, BOOL bAlertable) {
    if (g_time_fuzz && g_sleep_threshold > 0 && dwMilliseconds >= g_sleep_threshold) {
        return 0;
    }
    return g_realSleepEx(dwMilliseconds, bAlertable);
}

typedef LONG (WINAPI* FnNtDelayExecution)(BOOLEAN, PLARGE_INTEGER);
FnNtDelayExecution g_realNtDelayExecution = nullptr;
LONG WINAPI detour_NtDelayExecution(BOOLEAN Alertable, PLARGE_INTEGER Interval) {
    if (g_time_fuzz && g_sleep_threshold > 0 && Interval && Interval->QuadPart < 0) {
        // Negative interval == relative delay (in 100-ns units). Convert the
        // sleep threshold to the same unit and collapse over-long delays.
        LONGLONG thresh = -(LONGLONG)g_sleep_threshold * 10000LL;
        if (Interval->QuadPart < thresh) {
            LARGE_INTEGER nearZero;
            nearZero.QuadPart = -1000; // ~0.1 ms
            return g_realNtDelayExecution(Alertable, &nearZero);
        }
    }
    return g_realNtDelayExecution(Alertable, Interval);
}

typedef DWORD (WINAPI* FnGetTickCount)();
FnGetTickCount g_realGetTickCount = nullptr;
DWORD WINAPI detour_GetTickCount() {
    DWORD real = g_realGetTickCount();
    if (g_time_fuzz && g_uptime_offset_ms > 0) {
        DWORD delta = real - g_real_boot_tick;  // monotonic since install
        return (DWORD)(delta + g_uptime_offset_ms);
    }
    return real;
}

typedef ULONGLONG (WINAPI* FnGetTickCount64)();
FnGetTickCount64 g_realGetTickCount64 = nullptr;
ULONGLONG WINAPI detour_GetTickCount64() {
    ULONGLONG real = g_realGetTickCount64();
    if (g_time_fuzz && g_uptime_offset_ms > 0) {
        ULONGLONG delta = real - g_real_boot_tick;
        return (ULONGLONG)(delta + g_uptime_offset_ms);
    }
    return real;
}

}  // namespace

SpoofProfile LoadSpoofFromEnv() {
    SpoofProfile p;
    char buf[256] = {0};
    if (GetEnvironmentVariableA("EAGLE_SPOOF_HOSTNAME", buf, sizeof(buf))) {
        p.enabled = true;
        // convert UTF-8 env to wide
        int wlen = MultiByteToWideChar(CP_UTF8, 0, buf, -1, nullptr, 0);
        if (wlen > 0) {
            wchar_t* w = new wchar_t[wlen];
            MultiByteToWideChar(CP_UTF8, 0, buf, -1, w, wlen);
            p.hostname = w;
            delete[] w;
        }
    }
    if (GetEnvironmentVariableA("EAGLE_SPOOF_MAC", buf, sizeof(buf))) {
        if (parse_mac(buf, p.mac)) {
            p.mac_valid = true;
            p.enabled = true;
        }
    }
    if (GetEnvironmentVariableA("EAGLE_SPOOF_CPUS", buf, sizeof(buf))) {
        int c = atoi(buf);
        if (c > 0) { p.processor_count = (DWORD)c; p.enabled = true; }
    }
    if (GetEnvironmentVariableA("EAGLE_SPOOF_MOUSE", buf, sizeof(buf))) {
        p.mouse_present = (buf[0] != '0');
        p.enabled = true;
    }
    // Time fuzzing can be enabled standalone (no identity spoof needed).
    char tbuf[16] = {0};
    if (GetEnvironmentVariableA("EAGLE_SPOOF_TIME", tbuf, sizeof(tbuf)) &&
        tbuf[0] == '1') {
        p.time_fuzz = true;
    }
    if (GetEnvironmentVariableA("EAGLE_SPOOF_SLEEP_MS", buf, sizeof(buf))) {
        int ms = atoi(buf);
        if (ms > 0) { p.sleep_fast_return_ms = (DWORD)ms; p.time_fuzz = true; }
    }
    if (GetEnvironmentVariableA("EAGLE_SPOOF_UPTIME_S", buf, sizeof(buf))) {
        long long s = strtoll(buf, nullptr, 10);
        if (s > 0) { p.uptime_offset_ms = s * 1000LL; p.time_fuzz = true; }
    }
    return p;
}

void InstallSpoofing(const SpoofProfile& p) {
    if (!p.enabled && !p.time_fuzz) return;

    void* orig = nullptr;

    if (p.enabled) {
        g_enabled = true;
        if (!p.hostname.empty()) {
            g_hostname = p.hostname.c_str();
            g_hostname_len = p.hostname.size();
        }
        if (p.mac_valid) {
            memcpy(g_mac, p.mac, 6);
            g_mac_valid = true;
        }
        if (p.processor_count > 0) g_cpus = p.processor_count;
        g_mouse = p.mouse_present;

        HookIATAll("kernel32.dll", "GetComputerNameExW",
                   (void*)detour_GetComputerNameExW, &orig);
        g_realGetComputerNameExW = (FnGetComputerNameExW)orig;
        HookIATAll("kernel32.dll", "GetNativeSystemInfo",
                   (void*)detour_GetNativeSystemInfo, &orig);
        g_realGetNativeSystemInfo = (FnGetNativeSystemInfo)orig;
        HookIATAll("kernel32.dll", "GetSystemInfo",
                   (void*)detour_GetSystemInfo, &orig);
        g_realGetSystemInfo = (FnGetSystemInfo)orig;
        HookIATAll("user32.dll", "GetSystemMetrics",
                   (void*)detour_GetSystemMetrics, &orig);
        g_realGetSystemMetrics = (FnGetSystemMetrics)orig;
        HookIATAll("iphlpapi.dll", "GetAdaptersInfo",
                   (void*)detour_GetAdaptersInfo, &orig);
        g_realGetAdaptersInfo = (FnGetAdaptersInfo)orig;
        HookIATAll("kernel32.dll", "GetVolumeInformationW",
                   (void*)detour_GetVolumeInformationW, &orig);
        g_realGetVolumeInformationW = (FnGetVolumeInformationW)orig;
    }

    if (p.time_fuzz) {
        g_time_fuzz = true;
        g_sleep_threshold = p.sleep_fast_return_ms > 0 ? p.sleep_fast_return_ms : 60000;
        g_uptime_offset_ms = p.uptime_offset_ms;
        g_real_boot_tick = GetTickCount();

        HookIATAll("kernel32.dll", "Sleep", (void*)detour_Sleep, &orig);
        g_realSleep = (FnSleep)orig;
        HookIATAll("kernel32.dll", "SleepEx", (void*)detour_SleepEx, &orig);
        g_realSleepEx = (FnSleepEx)orig;
        HookIATAll("kernel32.dll", "GetTickCount", (void*)detour_GetTickCount, &orig);
        g_realGetTickCount = (FnGetTickCount)orig;
        HookIATAll("kernel32.dll", "GetTickCount64", (void*)detour_GetTickCount64, &orig);
        g_realGetTickCount64 = (FnGetTickCount64)orig;
        HookIATAll("ntdll.dll", "NtDelayExecution", (void*)detour_NtDelayExecution, &orig);
        g_realNtDelayExecution = (FnNtDelayExecution)orig;
    }
}

}  // namespace eagle
