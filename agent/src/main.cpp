// main.cpp - EagleSandbox guest agent entry point.
//
// The agent is built as a DLL that is injected into the analysis target
// process. On load it reads its configuration from the environment, installs
// the behavioral hooks, and starts a background thread that periodically
// uploads buffered events to the control plane. A final upload is attempted on
// unload.
//
// ORIGINAL CODE. The injection/loading mechanism is intentionally left to the
// operator's tooling; this file only implements the agent's runtime behavior.
#define _WIN32_WINNT 0x0601
#include "eagle_common.h"
#include "eagle_monitor.h"
#include "eagle_transport.h"
#include "eagle_spoof.h"
#include "eagle_guard.h"

#include <windows.h>

namespace {
eagle::Config g_cfg;
volatile bool g_running = false;

void read_env(eagle::Config& cfg) {
    char buf[512] = {0};
    if (GetEnvironmentVariableA("EAGLE_SERVER", buf, sizeof(buf)))
        cfg.server = buf;
    if (GetEnvironmentVariableA("EAGLE_TASK_ID", buf, sizeof(buf)))
        cfg.task_id = buf;
    if (GetEnvironmentVariableA("EAGLE_AGENT_ID", buf, sizeof(buf)))
        cfg.agent_id = buf;
}

void flush_once() {
    if (!eagle::HasBuffered()) return;
    std::string json = eagle::SerializeEvents();
    eagle::UploadReport(g_cfg, json);
    eagle::ClearBuffer();
}

DWORD WINAPI FlushThread(LPVOID) {
    while (g_running) {
        Sleep(15000);
        flush_once();
    }
    return 0;
}
}  // namespace

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        read_env(g_cfg);
        eagle::ApplyConfig(g_cfg);
        // Apply the environment profile (anti-detection): present benign
        // identifiers so the sample cannot fingerprint the sandbox.
        eagle::InstallSpoofing(eagle::LoadSpoofFromEnv());
        eagle::InstallMonitoring();
        // Integrity watchdog: validates hooked prologues, the agent's own code
        // section, and event-sequence continuity. A breach silences uploads so
        // a tampered stream can never leave the guest as trusted data.
        eagle::EagleGuardStart();
        g_running = true;
        CloseHandle(CreateThread(nullptr, 0, FlushThread, nullptr, 0, nullptr));
        return TRUE;
    } else if (reason == DLL_PROCESS_DETACH) {
        g_running = false;
        eagle::EagleGuardStop();
        flush_once();  // best-effort final upload
        return TRUE;
    }
    return TRUE;
}
