// eagle_spoof.h - original anti-detection (environment spoofing) module.
//
// This is the guest-side realization of the control plane's "environment
// profile": the agent intercepts a handful of identification APIs that malware
// uses to fingerprint the analysis sandbox and returns the benign,
// consumer-grade values supplied by EagleSandbox's envprofile generator. By
// doing so the sample cannot tell it is running inside a sandbox.
//
// The interception techniques (IAT patching) are independently authored and
// contain no code or style derived from any third-party sandbox project. The
// module presents a clean environment to the analyzed sample and is implemented
// from scratch.
#pragma once

#include <windows.h>
#include <string>

namespace eagle {

// SpoofProfile holds the benign identifiers the agent should report. It is
// populated from the control-plane environment profile (delivered to the guest
// out-of-band, e.g. via environment variables at injector launch).
struct SpoofProfile {
    bool enabled = false;
    std::wstring hostname;                 // NetBIOS/DNS hostname to return
    unsigned char mac[6] = {0};            // consumer-OUI MAC to report
    bool mac_valid = false;
    DWORD processor_count = 0;             // logical processors to report
    bool mouse_present = true;             // pretend a mouse is attached

    // Time fuzzing (anti time-based sandbox evasion). When time_fuzz is set,
    // long sleeps are collapsed to near-zero so malware cannot outwait the
    // analysis window, and GetTickCount/GetTickCount64 can be offset to report
    // a long, "used machine" uptime derived from the environment profile.
    bool time_fuzz = false;                // master switch for the time hooks
    DWORD sleep_fast_return_ms = 0;        // >= this -> Sleep returns instantly
    LONGLONG uptime_offset_ms = 0;         // reported boot offset (0 = disabled)
};

// LoadSpoofFromEnv reads the spoof profile from environment variables set by
// the launch tooling:
//   EAGLE_SPOOF_HOSTNAME  e.g. DESKTOP-7K2PQLM
//   EAGLE_SPOOF_MAC       e.g. AC-BC-32-11-22-33
//   EAGLE_SPOOF_CPUS      e.g. 8
//   EAGLE_SPOOF_MOUSE     0 or 1
//   EAGLE_SPOOF_TIME      1 to enable time fuzzing (can be set standalone)
//   EAGLE_SPOOF_SLEEP_MS  long-sleep collapse threshold, e.g. 60000
//   EAGLE_SPOOF_UPTIME_S  reported uptime in seconds, e.g. 604800
// When none are present the returned profile is disabled (no spoofing).
SpoofProfile LoadSpoofFromEnv();

// InstallSpoofing patches the identification APIs in every loaded module so
// that subsequent calls from the analyzed sample return the spoofed values.
void InstallSpoofing(const SpoofProfile& p);

}  // namespace eagle
