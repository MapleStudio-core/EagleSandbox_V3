// eagle_guard.h - agent-side integrity watchdog for EagleSandbox.
//
// IMPORTANT (compliance): original EagleSandbox code, independently authored.
// Nothing here is copied from any third-party sandbox or EDR agent. The guard
// protects the monitoring agent itself against the sample: it periodically
// re-validates the prologues of hooked functions (CRC32), checks that the
// agent's own code section has not been made writable (unhook precursor), and
// verifies event-sequence continuity of the buffered / uploaded stream.
//
// Any detected tampering sets g_eagleIntegrityBreached. The transport refuses
// uploads while the flag is set: a stream that was silenced or selectively
// patched must never leave the guest as trusted data (anti-forgery
// containment). The breach itself is recorded as an agent meta-event, and the
// control plane flags the missing stream via containment.Integrity().
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>

namespace eagle {

// Set once by any guard self-check that detects tampering.
extern std::atomic<bool> g_eagleIntegrityBreached;

// Snapshot the first bytes of a hooked function and validate them
// periodically. Call after the hook is installed so the snapshot captures the
// patched prologue. The first registration starts the guard thread
// automatically.
void EagleGuardRegisterPrologue(const void* target, const char* name);

// Start / stop the periodic self-check thread (both idempotent).
void EagleGuardStart();
void EagleGuardStop();

// True once integrity is breached.
bool EagleIntegrityBreached();

// Watchdog: scan a serialized report (the JSON produced by SerializeEvents)
// for monotonic event-sequence continuity. A gap sets the breach flag. Called
// by the transport before upload and periodically by the guard thread.
void EagleGuardCheckReportSeqs(const std::string& json);

}  // namespace eagle
