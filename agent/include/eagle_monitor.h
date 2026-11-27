// eagle_monitor.h - behavioral monitoring surface for the EagleSandbox agent.
#pragma once

#include "eagle_common.h"
#include <string>

namespace eagle {

// Install all behavioral hooks. Returns true if at least the core hooks were
// placed. Must be called from a context where the target functions are not
// concurrently executing (typically right after injection / DLL load).
bool InstallMonitoring();

// Record a behavior event into the in-memory buffer (thread-safe).
void Emit(const Event& e);

// Inject the runtime configuration (task / agent identifiers).
void ApplyConfig(const Config& cfg);

// Suppress/re-enable event emission (used while the agent uploads its own
// report so the transport calls are not recorded).
void SetReporting(bool on);

// Serialize the buffered events as an AgentReport JSON document.
std::string SerializeEvents();

size_t BufferedCount();
bool HasBuffered();
void ClearBuffer();

}  // namespace eagle
