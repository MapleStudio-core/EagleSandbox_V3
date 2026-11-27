// eagle_agent.cpp - EagleSandbox Agent DLL Entry Point
//
// This is the main entry point for the EagleSandbox agent DLL.
// It initializes all monitoring subsystems, sets up hooks, and manages
// the agent lifecycle within the target process.

#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <shlwapi.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "eagle_api.h"
#include "eagle_hooks.h"
#include "eagle_guard.h"
#include "eagle_spoof.h"
#include "eagle_contain.h"
#include "eagle_anti_debug.h"
#include "eagle_crypto_monitor.h"
#include "eagle_process_monitor.h"
#include "eagle_net_monitor.h"
#include "eagle_file_monitor.h"
#include "eagle_registry_monitor.h"

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "advapi32.lib")

// ---------------------------------------------------------------------------
// Global state
// ---------------------------------------------------------------------------

static struct {
    BOOL initialized;
    BOOL agent_mode;
    BOOL contain_mode;
    HMODULE self_module;
    DWORD self_pid;
    DWORD target_pid;
    char target_path[MAX_PATH];
    char config_path[MAX_PATH];
    char log_path[MAX_PATH];
    char report_path[MAX_PATH];
    HANDLE log_file;
    HANDLE report_file;
    CRITICAL_SECTION log_cs;
    DWORD start_tick;
    DWORD event_count;
    DWORD error_count;
    EAGLE_AGENT_CONFIG config;
} g_agent = {0};

// ---------------------------------------------------------------------------
// Agent configuration
// ---------------------------------------------------------------------------

typedef struct {
    BOOL enable_hooks;
    BOOL enable_spoof;
    BOOL enable_contain;
    BOOL enable_anti_debug;
    BOOL enable_crypto_monitor;
    BOOL enable_process_monitor;
    BOOL enable_net_monitor;
    BOOL enable_file_monitor;
    BOOL enable_registry_monitor;
    BOOL enable_guard;
    BOOL verbose_logging;
    DWORD max_events;
    DWORD flush_interval_ms;
    char output_dir[MAX_PATH];
} EAGLE_AGENT_CONFIG;

static void eagle_agent_default_config(EAGLE_AGENT_CONFIG* cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(EAGLE_AGENT_CONFIG));
    cfg->enable_hooks = TRUE;
    cfg->enable_spoof = TRUE;
    cfg->enable_contain = TRUE;
    cfg->enable_anti_debug = TRUE;
    cfg->enable_crypto_monitor = TRUE;
    cfg->enable_process_monitor = TRUE;
    cfg->enable_net_monitor = TRUE;
    cfg->enable_file_monitor = TRUE;
    cfg->enable_registry_monitor = TRUE;
    cfg->enable_guard = TRUE;
    cfg->verbose_logging = FALSE;
    cfg->max_events = 100000;
    cfg->flush_interval_ms = 500;
    strncpy_s(cfg->output_dir, MAX_PATH, "C:\\EagleSandbox\\output", _TRUNCATE);
}

// ---------------------------------------------------------------------------
// Logging
// ---------------------------------------------------------------------------

static void eagle_log(const char* level, const char* fmt, ...) {
    EnterCriticalSection(&g_agent.log_cs);

    SYSTEMTIME st;
    GetLocalTime(&st);

    char time_buf[64];
    snprintf(time_buf, sizeof(time_buf), "%04d-%02d-%02d %02d:%02d:%02d.%03d",
             st.wYear, st.wMonth, st.wDay,
             st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);

    char msg_buf[2048];
    va_list args;
    va_start(args, fmt);
    vsnprintf(msg_buf, sizeof(msg_buf), fmt, args);
    va_end(args);

    char line_buf[2200];
    snprintf(line_buf, sizeof(line_buf), "[%s] [%s] %s\n", time_buf, level, msg_buf);

    if (g_agent.log_file != INVALID_HANDLE_VALUE) {
        DWORD written;
        WriteFile(g_agent.log_file, line_buf, (DWORD)strlen(line_buf), &written, NULL);
    }

    LeaveCriticalSection(&g_agent.log_cs);
}

#define LOG_INFO(fmt, ...)  eagle_log("INFO", fmt, ##__VA_ARGS__)
#define LOG_WARN(fmt, ...)  eagle_log("WARN", fmt, ##__VA_ARGS__)
#define LOG_ERROR(fmt, ...) eagle_log("ERROR", fmt, ##__VA_ARGS__)
#define LOG_DEBUG(fmt, ...) eagle_log("DEBUG", fmt, ##__VA_ARGS__)

// ---------------------------------------------------------------------------
// Event recording
// ---------------------------------------------------------------------------

typedef struct {
    DWORD timestamp_ms;
    DWORD pid;
    DWORD tid;
    char event_type[64];
    char api_name[128];
    char details[512];
    DWORD severity; // 0=info, 1=low, 2=medium, 3=high, 4=critical
} EAGLE_EVENT;

#define MAX_EVENTS 100000
static EAGLE_EVENT g_events[MAX_EVENTS];
static volatile LONG g_event_index = 0;
static CRITICAL_SECTION g_event_cs;

static void eagle_record_event(const char* type, const char* api, const char* details, DWORD severity) {
    LONG idx = InterlockedIncrement(&g_event_index) - 1;
    if (idx >= MAX_EVENTS) {
        idx = idx % MAX_EVENTS;
    }

    EAGLE_EVENT* evt = &g_events[idx];
    evt->timestamp_ms = GetTickCount() - g_agent.start_tick;
    evt->pid = GetCurrentProcessId();
    evt->tid = GetCurrentThreadId();
    strncpy_s(evt->event_type, sizeof(evt->event_type), type, _TRUNCATE);
    strncpy_s(evt->api_name, sizeof(evt->api_name), api, _TRUNCATE);
    strncpy_s(evt->details, sizeof(evt->details), details, _TRUNCATE);
    evt->severity = severity;

    g_agent.event_count++;
}

// ---------------------------------------------------------------------------
// Report generation
// ---------------------------------------------------------------------------

static void eagle_write_report(void) {
    if (g_agent.report_file == INVALID_HANDLE_VALUE) return;

    char buf[4096];
    DWORD written;

    // Header
    snprintf(buf, sizeof(buf),
        "{\n"
        "  \"agent_version\": \"3.0.0\",\n"
        "  \"target_pid\": %lu,\n"
        "  \"target_path\": \"%s\",\n"
        "  \"duration_ms\": %lu,\n"
        "  \"total_events\": %lu,\n"
        "  \"total_errors\": %lu,\n"
        "  \"events\": [\n",
        g_agent.target_pid,
        g_agent.target_path,
        GetTickCount() - g_agent.start_tick,
        g_agent.event_count,
        g_agent.error_count);
    WriteFile(g_agent.report_file, buf, (DWORD)strlen(buf), &written, NULL);

    // Write events
    LONG count = g_event_index;
    if (count > MAX_EVENTS) count = MAX_EVENTS;

    for (LONG i = 0; i < count && i < 10000; i++) {
        EAGLE_EVENT* evt = &g_events[i];
        snprintf(buf, sizeof(buf),
            "    {\"ts\": %lu, \"pid\": %lu, \"tid\": %lu, "
            "\"type\": \"%s\", \"api\": \"%s\", \"details\": \"%s\", \"severity\": %lu}%s\n",
            evt->timestamp_ms, evt->pid, evt->tid,
            evt->event_type, evt->api_name, evt->details, evt->severity,
            (i < count - 1 && i < 9999) ? "," : "");
        WriteFile(g_agent.report_file, buf, (DWORD)strlen(buf), &written, NULL);
    }

    // Footer
    snprintf(buf, sizeof(buf), "  ]\n}\n");
    WriteFile(g_agent.report_file, buf, (DWORD)strlen(buf), &written, NULL);

    LOG_INFO("Report written: %lu events, %lu ms duration", g_agent.event_count, GetTickCount() - g_agent.start_tick);
}

// ---------------------------------------------------------------------------
// Initialization
// ---------------------------------------------------------------------------

static BOOL eagle_agent_init(HMODULE hModule, BOOL agent_mode) {
    if (g_agent.initialized) return TRUE;

    memset(&g_agent, 0, sizeof(g_agent));
    g_agent.self_module = hModule;
    g_agent.self_pid = GetCurrentProcessId();
    g_agent.agent_mode = agent_mode;
    g_agent.start_tick = GetTickCount();
    g_agent.log_file = INVALID_HANDLE_VALUE;
    g_agent.report_file = INVALID_HANDLE_VALUE;

    InitializeCriticalSection(&g_agent.log_cs);
    InitializeCriticalSection(&g_event_cs);

    // Get target path
    GetModuleFileNameA(NULL, g_agent.target_path, MAX_PATH);
    g_agent.target_pid = GetCurrentProcessId();

    // Set default config
    eagle_agent_default_config(&g_agent.config);

    // Create output directory
    CreateDirectoryA("C:\\EagleSandbox", NULL);
    CreateDirectoryA("C:\\EagleSandbox\\output", NULL);

    // Open log file
    snprintf(g_agent.log_path, MAX_PATH, "C:\\EagleSandbox\\output\\agent_%lu.log", g_agent.target_pid);
    g_agent.log_file = CreateFileA(g_agent.log_path, GENERIC_WRITE, FILE_SHARE_READ,
                                   NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);

    // Open report file
    snprintf(g_agent.report_path, MAX_PATH, "C:\\EagleSandbox\\output\\report_%lu.json", g_agent.target_pid);
    g_agent.report_file = CreateFileA(g_agent.report_path, GENERIC_WRITE, FILE_SHARE_READ,
                                      NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);

    LOG_INFO("=== EagleSandbox Agent v3.0 Initializing ===");
    LOG_INFO("PID: %lu, Path: %s", g_agent.target_pid, g_agent.target_path);
    LOG_INFO("Mode: %s", agent_mode ? "agent" : "contain");

    return TRUE;
}

// ---------------------------------------------------------------------------
// Subsystem initialization
// ---------------------------------------------------------------------------

static BOOL eagle_init_subsystems(void) {
    EAGLE_AGENT_CONFIG* cfg = &g_agent.config;

    // Initialize anti-debug first (protects other initialization)
    if (cfg->enable_anti_debug) {
        LOG_INFO("Initializing anti-debug subsystem...");
        if (eagle_anti_debug_init() == EAGLE_OK) {
            LOG_INFO("Anti-debug subsystem initialized");
            eagle_record_event("init", "anti_debug", "Anti-debug subsystem initialized", 0);
        } else {
            LOG_WARN("Anti-debug initialization failed");
            g_agent.error_count++;
        }
    }

    // Initialize guard (integrity monitoring)
    if (cfg->enable_guard) {
        LOG_INFO("Initializing guard subsystem...");
        eagle_guard_init();
        eagle_guard_set_callback(NULL, NULL); // Use default callback
        eagle_guard_start();
        LOG_INFO("Guard subsystem initialized");
        eagle_record_event("init", "guard", "Guard subsystem initialized", 0);
    }

    // Initialize environment spoofing
    if (cfg->enable_spoof) {
        LOG_INFO("Initializing spoof subsystem...");
        eagle_spoof_init();
        eagle_spoof_set_profile("default");
        eagle_spoof_enable(TRUE);
        LOG_INFO("Spoof subsystem initialized");
        eagle_record_event("init", "spoof", "Environment spoofing initialized", 0);
    }

    // Initialize containment
    if (cfg->enable_contain) {
        LOG_INFO("Initializing containment subsystem...");
        eagle_contain_init();
        eagle_contain_apply_all();
        LOG_INFO("Containment subsystem initialized");
        eagle_record_event("init", "contain", "Containment applied", 0);
    }

    // Initialize API hooks
    if (cfg->enable_hooks) {
        LOG_INFO("Initializing hook subsystem...");
        eagle_hooks_init();
        LOG_INFO("Hook subsystem initialized");
        eagle_record_event("init", "hooks", "API hooks installed", 0);
    }

    // Initialize crypto monitor
    if (cfg->enable_crypto_monitor) {
        LOG_INFO("Initializing crypto monitor...");
        eagle_crypto_init();
        eagle_crypto_start();
        LOG_INFO("Crypto monitor initialized");
        eagle_record_event("init", "crypto", "Crypto monitor started", 0);
    }

    // Initialize process monitor
    if (cfg->enable_process_monitor) {
        LOG_INFO("Initializing process monitor...");
        eagle_process_init();
        eagle_process_start();
        LOG_INFO("Process monitor initialized");
        eagle_record_event("init", "process", "Process monitor started", 0);
    }

    // Initialize network monitor
    if (cfg->enable_net_monitor) {
        LOG_INFO("Initializing network monitor...");
        eagle_net_init();
        eagle_net_start();
        LOG_INFO("Network monitor initialized");
        eagle_record_event("init", "network", "Network monitor started", 0);
    }

    // Initialize file monitor
    if (cfg->enable_file_monitor) {
        LOG_INFO("Initializing file monitor...");
        eagle_file_init();
        eagle_file_start();
        LOG_INFO("File monitor initialized");
        eagle_record_event("init", "file", "File monitor started", 0);
    }

    // Initialize registry monitor
    if (cfg->enable_registry_monitor) {
        LOG_INFO("Initializing registry monitor...");
        eagle_registry_init();
        eagle_registry_start();
        LOG_INFO("Registry monitor initialized");
        eagle_record_event("init", "registry", "Registry monitor started", 0);
    }

    return TRUE;
}

// ---------------------------------------------------------------------------
// Shutdown
// ---------------------------------------------------------------------------

static void eagle_agent_shutdown(void) {
    if (!g_agent.initialized) return;

    LOG_INFO("=== EagleSandbox Agent Shutting Down ===");
    LOG_INFO("Duration: %lu ms, Events: %lu, Errors: %lu",
             GetTickCount() - g_agent.start_tick,
             g_agent.event_count,
             g_agent.error_count);

    // Shutdown subsystems in reverse order
    eagle_registry_stop();
    eagle_registry_cleanup();
    eagle_file_stop();
    eagle_file_cleanup();
    eagle_net_stop();
    eagle_net_cleanup();
    eagle_process_stop();
    eagle_process_cleanup();
    eagle_crypto_stop();
    eagle_crypto_cleanup();
    eagle_hooks_cleanup();
    eagle_contain_cleanup();
    eagle_spoof_cleanup();
    eagle_guard_stop();
    eagle_guard_cleanup();
    eagle_anti_debug_cleanup();

    // Write final report
    eagle_write_report();

    // Close files
    if (g_agent.log_file != INVALID_HANDLE_VALUE) {
        CloseHandle(g_agent.log_file);
        g_agent.log_file = INVALID_HANDLE_VALUE;
    }
    if (g_agent.report_file != INVALID_HANDLE_VALUE) {
        CloseHandle(g_agent.report_file);
        g_agent.report_file = INVALID_HANDLE_VALUE;
    }

    DeleteCriticalSection(&g_agent.log_cs);
    DeleteCriticalSection(&g_event_cs);

    g_agent.initialized = FALSE;
}

// ---------------------------------------------------------------------------
// DLL Entry Point
// ---------------------------------------------------------------------------

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved) {
    switch (reason) {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(hModule);
        if (!eagle_agent_init(hModule, TRUE)) {
            return FALSE;
        }
        g_agent.initialized = TRUE;
        eagle_init_subsystems();
        LOG_INFO("Agent fully initialized and operational");
        break;

    case DLL_PROCESS_DETACH:
        eagle_agent_shutdown();
        break;

    case DLL_THREAD_ATTACH:
    case DLL_THREAD_DETACH:
        break;
    }

    return TRUE;
}

// ---------------------------------------------------------------------------
// Exported functions
// ---------------------------------------------------------------------------

extern "C" {

__declspec(dllexport) DWORD eagle_agent_version(void) {
    return 0x03000000; // 3.0.0.0
}

__declspec(dllexport) const char* eagle_agent_version_string(void) {
    return "EagleSandbox Agent v3.0.0";
}

__declspec(dllexport) BOOL eagle_agent_is_initialized(void) {
    return g_agent.initialized;
}

__declspec(dllexport) DWORD eagle_agent_get_event_count(void) {
    return g_agent.event_count;
}

__declspec(dllexport) DWORD eagle_agent_get_error_count(void) {
    return g_agent.error_count;
}

__declspec(dllexport) DWORD eagle_agent_get_uptime_ms(void) {
    return GetTickCount() - g_agent.start_tick;
}

__declspec(dllexport) void eagle_agent_flush(void) {
    eagle_write_report();
}

__declspec(dllexport) BOOL eagle_agent_set_config(const char* key, const char* value) {
    if (!key || !value) return FALSE;

    LOG_INFO("Config update: %s = %s", key, value);

    if (strcmp(key, "spoof_profile") == 0) {
        eagle_spoof_set_profile(value);
        return TRUE;
    }
    if (strcmp(key, "verbose") == 0) {
        g_agent.config.verbose_logging = (strcmp(value, "true") == 0);
        return TRUE;
    }

    return FALSE;
}

__declspec(dllexport) BOOL eagle_agent_get_status(char* buf, DWORD buf_size) {
    if (!buf || buf_size == 0) return FALSE;

    snprintf(buf, buf_size,
        "{\"initialized\":%s,\"pid\":%lu,\"events\":%lu,\"errors\":%lu,"
        "\"uptime_ms\":%lu,\"mode\":\"%s\"}",
        g_agent.initialized ? "true" : "false",
        g_agent.target_pid,
        g_agent.event_count,
        g_agent.error_count,
        GetTickCount() - g_agent.start_tick,
        g_agent.agent_mode ? "agent" : "contain");

    return TRUE;
}

} // extern "C"
