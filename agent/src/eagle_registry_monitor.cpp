// eagle_registry_monitor.cpp - Registry monitoring implementation
//
// SECURITY: This is a DEFENSIVE monitoring module.

#include "eagle_registry_monitor.h"
#include "eagle_common.h"
#include <algorithm>
#include <cstring>

namespace eagle {

RegistryMonitor::RegistryMonitor() : initialized_(false) {}
RegistryMonitor::~RegistryMonitor() { Clear(); }

bool RegistryMonitor::Initialize() {
    initialized_ = true;
    events_.reserve(2048);
    return true;
}

void RegistryMonitor::AddEvent(const RegEvent& event) {
    std::lock_guard<std::mutex> lock(mutex_);
    events_.push_back(event);
}

void RegistryMonitor::RecordCreateKey(uint32_t pid, const char* key_path,
                                       bool success) {
    RegEvent event;
    event.type = RegEventType::kCreateKey;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.key_path = NormalizePath(key_path ? key_path : "");
    event.success = success;
    AddEvent(event);
}

void RegistryMonitor::RecordOpenKey(uint32_t pid, const char* key_path,
                                     bool success) {
    RegEvent event;
    event.type = RegEventType::kOpenKey;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.key_path = NormalizePath(key_path ? key_path : "");
    event.success = success;
    AddEvent(event);
}

void RegistryMonitor::RecordDeleteKey(uint32_t pid, const char* key_path,
                                       bool success) {
    RegEvent event;
    event.type = RegEventType::kDeleteKey;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.key_path = NormalizePath(key_path ? key_path : "");
    event.success = success;
    AddEvent(event);
}

void RegistryMonitor::RecordSetValue(uint32_t pid, const char* key_path,
                                      const char* value_name,
                                      uint32_t value_type,
                                      const void* data,
                                      uint32_t data_size) {
    RegEvent event;
    event.type = RegEventType::kSetValue;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.key_path = NormalizePath(key_path ? key_path : "");
    event.value_name = value_name ? value_name : "";
    event.value_type = value_type;
    event.success = true;

    if (data && data_size > 0) {
        event.raw_data.assign(static_cast<const uint8_t*>(data),
                              static_cast<const uint8_t*>(data) + data_size);
        // Convert to string for REG_SZ/REG_EXPAND_SZ
        if (value_type == REG_SZ || value_type == REG_EXPAND_SZ) {
            event.value_data.assign(static_cast<const char*>(data),
                                    std::min(data_size, 1024u));
        } else if (value_type == REG_DWORD && data_size >= 4) {
            uint32_t val = *static_cast<const uint32_t*>(data);
            event.value_data = std::to_string(val);
        }
    }

    AddEvent(event);
}

void RegistryMonitor::RecordDeleteValue(uint32_t pid, const char* key_path,
                                         const char* value_name,
                                         bool success) {
    RegEvent event;
    event.type = RegEventType::kDeleteValue;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.key_path = NormalizePath(key_path ? key_path : "");
    event.value_name = value_name ? value_name : "";
    event.success = success;
    AddEvent(event);
}

std::vector<RegEvent> RegistryMonitor::GetEvents() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return events_;
}

std::vector<RegEvent> RegistryMonitor::GetEventsByProcess(uint32_t pid) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<RegEvent> result;
    for (const auto& e : events_) {
        if (e.process_id == pid) result.push_back(e);
    }
    return result;
}

std::vector<RegEvent> RegistryMonitor::GetEventsByKey(
    const std::string& key_path) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::string normalized = NormalizePath(key_path);
    std::vector<RegEvent> result;
    for (const auto& e : events_) {
        if (e.key_path.find(normalized) != std::string::npos) {
            result.push_back(e);
        }
    }
    return result;
}

// ---------------------------------------------------------------------------
// Threat detection
// ---------------------------------------------------------------------------

std::vector<RegThreat> RegistryMonitor::DetectThreats() const {
    std::vector<RegThreat> all;

    auto persist = DetectPersistence();
    all.insert(all.end(), persist.begin(), persist.end());

    auto security = DetectSecurityChanges();
    all.insert(all.end(), security.begin(), security.end());

    auto service = DetectServiceInstall();
    all.insert(all.end(), service.begin(), service.end());

    auto injection = DetectInjection();
    all.insert(all.end(), injection.begin(), injection.end());

    return all;
}

std::vector<RegThreat> RegistryMonitor::DetectPersistence() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<RegThreat> findings;

    for (const auto& e : events_) {
        if (e.type != RegEventType::kSetValue &&
            e.type != RegEventType::kCreateKey) continue;

        std::string path_lower = e.key_path;
        std::transform(path_lower.begin(), path_lower.end(),
                       path_lower.begin(), ::tolower);

        // Run key persistence
        if (IsRunKey(path_lower)) {
            RegThreat threat;
            threat.type = RegThreatType::kRunKeyPersistence;
            threat.process_id = e.process_id;
            threat.timestamp = e.timestamp;
            threat.confidence = 0.85;
            threat.key_path = e.key_path;
            threat.value_name = e.value_name;
            threat.mitre_technique = "T1547.001";
            threat.description = "Run key persistence: " + e.key_path +
                                "\\" + e.value_name + " = " + e.value_data;
            threat.evidence = "value=" + e.value_data;
            findings.push_back(threat);
        }

        // Shell extension
        if (path_lower.find("shellex\\") != std::string::npos ||
            path_lower.find("shell extensions\\") != std::string::npos) {
            RegThreat threat;
            threat.type = RegThreatType::kShellExtension;
            threat.process_id = e.process_id;
            threat.timestamp = e.timestamp;
            threat.confidence = 0.7;
            threat.key_path = e.key_path;
            threat.mitre_technique = "T1546.014";
            threat.description = "Shell extension registered: " + e.key_path;
            findings.push_back(threat);
        }

        // AppInit_DLLs
        if (path_lower.find("appinit_dlls") != std::string::npos) {
            RegThreat threat;
            threat.type = RegThreatType::kAppInitDLL;
            threat.process_id = e.process_id;
            threat.timestamp = e.timestamp;
            threat.confidence = 0.9;
            threat.key_path = e.key_path;
            threat.value_name = e.value_name;
            threat.mitre_technique = "T1546.010";
            threat.description = "AppInit_DLLs modified: " + e.value_data;
            findings.push_back(threat);
        }

        // Winlogon modification
        if (path_lower.find("winlogon") != std::string::npos &&
            (e.value_name == "Userinit" || e.value_name == "Shell" ||
             e.value_name == "VmApplet")) {
            RegThreat threat;
            threat.type = RegThreatType::kWinlogonModification;
            threat.process_id = e.process_id;
            threat.timestamp = e.timestamp;
            threat.confidence = 0.9;
            threat.key_path = e.key_path;
            threat.value_name = e.value_name;
            threat.mitre_technique = "T1547.004";
            threat.description = "Winlogon modification: " + e.value_name +
                                " = " + e.value_data;
            findings.push_back(threat);
        }

        // BootExecute
        if (path_lower.find("bootexecute") != std::string::npos) {
            RegThreat threat;
            threat.type = RegThreatType::kBootExecute;
            threat.process_id = e.process_id;
            threat.timestamp = e.timestamp;
            threat.confidence = 0.9;
            threat.key_path = e.key_path;
            threat.mitre_technique = "T1547.012";
            threat.description = "BootExecute modified: " + e.value_data;
            findings.push_back(threat);
        }

        // Browser Helper Object
        if (path_lower.find("browser helper objects") != std::string::npos) {
            RegThreat threat;
            threat.type = RegThreatType::kBrowserHelperObject;
            threat.process_id = e.process_id;
            threat.timestamp = e.timestamp;
            threat.confidence = 0.8;
            threat.key_path = e.key_path;
            threat.mitre_technique = "T1176";
            threat.description = "Browser Helper Object registered: " +
                                e.key_path;
            findings.push_back(threat);
        }

        // Context menu extension
        if (path_lower.find("contextmenuhandlers") != std::string::npos ||
            path_lower.find("shellex\\contextmenuhandlers") != std::string::npos) {
            RegThreat threat;
            threat.type = RegThreatType::kContextMenuExtension;
            threat.process_id = e.process_id;
            threat.timestamp = e.timestamp;
            threat.confidence = 0.7;
            threat.key_path = e.key_path;
            threat.mitre_technique = "T1546.014";
            threat.description = "Context menu handler registered: " +
                                e.key_path;
            findings.push_back(threat);
        }
    }

    return findings;
}

std::vector<RegThreat> RegistryMonitor::DetectSecurityChanges() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<RegThreat> findings;

    for (const auto& e : events_) {
        if (e.type != RegEventType::kSetValue) continue;

        std::string path_lower = e.key_path;
        std::transform(path_lower.begin(), path_lower.end(),
                       path_lower.begin(), ::tolower);

        // Windows Defender disable
        if (IsDefenderKey(path_lower)) {
            if (e.value_name == "DisableAntiSpyware" ||
                e.value_name == "DisableAntiVirus" ||
                e.value_name == "DisableRealtimeMonitoring" ||
                e.value_name == "DisableBehaviorMonitoring") {
                if (e.value_data == "1" || e.value_data == "0x1") {
                    RegThreat threat;
                    threat.type = RegThreatType::kDefenderDisable;
                    threat.process_id = e.process_id;
                    threat.timestamp = e.timestamp;
                    threat.confidence = 0.95;
                    threat.key_path = e.key_path;
                    threat.value_name = e.value_name;
                    threat.mitre_technique = "T1562.001";
                    threat.description = "Windows Defender disabled: " +
                                        e.value_name + " = " + e.value_data;
                    findings.push_back(threat);
                }
            }
        }

        // UAC modification
        if (path_lower.find("consentpromptbehavioradmin") != std::string::npos ||
            path_lower.find("enablelua") != std::string::npos ||
            path_lower.find("promptonsecuredesktop") != std::string::npos) {
            RegThreat threat;
            threat.type = RegThreatType::kUACModification;
            threat.process_id = e.process_id;
            threat.timestamp = e.timestamp;
            threat.confidence = 0.85;
            threat.key_path = e.key_path;
            threat.value_name = e.value_name;
            threat.mitre_technique = "T1548.002";
            threat.description = "UAC settings modified: " + e.value_name +
                                " = " + e.value_data;
            findings.push_back(threat);
        }

        // Firewall rule change
        if (path_lower.find("firewallpolicy") != std::string::npos ||
            path_lower.find("firewallrules") != std::string::npos) {
            RegThreat threat;
            threat.type = RegThreatType::kFirewallRuleChange;
            threat.process_id = e.process_id;
            threat.timestamp = e.timestamp;
            threat.confidence = 0.7;
            threat.key_path = e.key_path;
            threat.mitre_technique = "T1562.004";
            threat.description = "Firewall rule modified: " + e.key_path;
            findings.push_back(threat);
        }

        // Security policy change
        if (IsSecurityKey(path_lower)) {
            RegThreat threat;
            threat.type = RegThreatType::kSecurityPolicyChange;
            threat.process_id = e.process_id;
            threat.timestamp = e.timestamp;
            threat.confidence = 0.7;
            threat.key_path = e.key_path;
            threat.value_name = e.value_name;
            threat.mitre_technique = "T1562";
            threat.description = "Security policy modified: " + e.key_path +
                                "\\" + e.value_name;
            findings.push_back(threat);
        }
    }

    return findings;
}

std::vector<RegThreat> RegistryMonitor::DetectServiceInstall() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<RegThreat> findings;

    for (const auto& e : events_) {
        if (e.type != RegEventType::kCreateKey &&
            e.type != RegEventType::kSetValue) continue;

        if (IsServiceKey(e.key_path)) {
            RegThreat threat;
            threat.type = RegThreatType::kServiceInstall;
            threat.process_id = e.process_id;
            threat.timestamp = e.timestamp;
            threat.confidence = 0.8;
            threat.key_path = e.key_path;
            threat.value_name = e.value_name;
            threat.mitre_technique = "T1543.003";
            threat.description = "Service installed/modified: " + e.key_path;
            if (e.value_name == "ImagePath") {
                threat.evidence = "ImagePath=" + e.value_data;
            }
            findings.push_back(threat);
        }
    }

    return findings;
}

std::vector<RegThreat> RegistryMonitor::DetectInjection() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<RegThreat> findings;

    for (const auto& e : events_) {
        if (e.type != RegEventType::kSetValue) continue;

        std::string path_lower = e.key_path;
        std::transform(path_lower.begin(), path_lower.end(),
                       path_lower.begin(), ::tolower);

        // Image File Execution Options (IFEO) debugger injection
        if (path_lower.find("image file execution options") != std::string::npos &&
            e.value_name == "Debugger") {
            RegThreat threat;
            threat.type = RegThreatType::kImageFileExecKey;
            threat.process_id = e.process_id;
            threat.timestamp = e.timestamp;
            threat.confidence = 0.95;
            threat.key_path = e.key_path;
            threat.value_name = e.value_name;
            threat.mitre_technique = "T1546.012";
            threat.description = "IFEO debugger injection: " + e.key_path +
                                " Debugger=" + e.value_data;
            findings.push_back(threat);
        }

        // Winsock LSP
        if (path_lower.find("winsock") != std::string::npos ||
            path_lower.find("namespace5") != std::string::npos ||
            path_lower.find("protocol_catalog") != std::string::npos) {
            RegThreat threat;
            threat.type = RegThreatType::kWinsockLSP;
            threat.process_id = e.process_id;
            threat.timestamp = e.timestamp;
            threat.confidence = 0.85;
            threat.key_path = e.key_path;
            threat.mitre_technique = "T1546.011";
            threat.description = "Winsock LSP installed: " + e.key_path;
            findings.push_back(threat);
        }

        // File type association hijack
        if (path_lower.find("classes\\") != std::string::npos &&
            path_lower.find("\\shell\\open\\command") != std::string::npos) {
            RegThreat threat;
            threat.type = RegThreatType::kFileTypeAssociation;
            threat.process_id = e.process_id;
            threat.timestamp = e.timestamp;
            threat.confidence = 0.7;
            threat.key_path = e.key_path;
            threat.mitre_technique = "T1546.001";
            threat.description = "File type association modified: " +
                                e.key_path + " = " + e.value_data;
            findings.push_back(threat);
        }
    }

    return findings;
}

RegistryMonitor::RegAnalysis RegistryMonitor::Analyze() const {
    std::lock_guard<std::mutex> lock(mutex_);

    RegAnalysis analysis;
    analysis.total_events = static_cast<uint32_t>(events_.size());

    for (const auto& e : events_) {
        switch (e.type) {
            case RegEventType::kCreateKey: analysis.keys_created++; break;
            case RegEventType::kDeleteKey: analysis.keys_deleted++; break;
            case RegEventType::kSetValue: analysis.values_set++; break;
            case RegEventType::kDeleteValue: analysis.values_deleted++; break;
            default: break;
        }
    }

    analysis.threat_count = 0;
    analysis.has_suspicious_activity =
        analysis.keys_created > 20 ||
        analysis.keys_deleted > 10;

    return analysis;
}

void RegistryMonitor::Clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    events_.clear();
}

bool RegistryMonitor::IsRunKey(const std::string& path) const {
    return path.find("\\run\\") != std::string::npos ||
           path.find("\\runonce\\") != std::string::npos ||
           path.find("\\runonceex\\") != std::string::npos;
}

bool RegistryMonitor::IsServiceKey(const std::string& path) const {
    return path.find("currentcontrolset\\services\\") != std::string::npos;
}

bool RegistryMonitor::IsSecurityKey(const std::string& path) const {
    return path.find("security\\") != std::string::npos ||
           path.find("policies\\") != std::string::npos;
}

bool RegistryMonitor::IsDefenderKey(const std::string& path) const {
    return path.find("windows defender") != std::string::npos ||
           path.find("defender\\") != std::string::npos;
}

bool RegistryMonitor::IsPersistenceKey(const std::string& path) const {
    return IsRunKey(path) ||
           path.find("startup") != std::string::npos ||
           path.find("winlogon") != std::string::npos ||
           path.find("appinit_dlls") != std::string::npos;
}

bool RegistryMonitor::IsInjectionKey(const std::string& path) const {
    return path.find("image file execution options") != std::string::npos ||
           path.find("winsock") != std::string::npos ||
           path.find("appinit_dlls") != std::string::npos;
}

std::string RegistryMonitor::NormalizePath(const std::string& path) const {
    std::string result = path;
    std::transform(result.begin(), result.end(), result.begin(), ::tolower);

    // Normalize root key names
    if (result.substr(0, 10) == "hkey_local") {
        result = "hklm" + result.substr(result.find('\\'));
    } else if (result.substr(0, 11) == "hkey_current") {
        result = "hkcu" + result.substr(result.find('\\'));
    }

    return result;
}

} // namespace eagle
