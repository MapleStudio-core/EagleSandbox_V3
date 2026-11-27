// eagle_registry_monitor.h - Registry monitoring for EagleSandbox agent
//
// Monitors registry operations to detect persistence mechanisms,
// security modifications, and suspicious configuration changes.
//
// SECURITY: This is a DEFENSIVE monitoring module.
#pragma once

#ifndef EAGLE_REGISTRY_MONITOR_H_
#define EAGLE_REGISTRY_MONITOR_H_

#include <Windows.h>
#include <cstdint>
#include <string>
#include <vector>
#include <mutex>
#include <unordered_map>

namespace eagle {

enum class RegEventType : uint32_t {
    kCreateKey = 0,
    kOpenKey,
    kDeleteKey,
    kSetValue,
    kQueryValue,
    kDeleteValue,
    kSetSecurity,
    kLast,
};

struct RegEvent {
    RegEventType    type;
    uint64_t        timestamp;
    uint32_t        process_id;
    std::string     process_name;
    std::string     key_path;       // Full registry path
    std::string     value_name;
    uint32_t        value_type;     // REG_SZ, REG_DWORD, etc.
    std::string     value_data;
    std::vector<uint8_t> raw_data;
    bool            success;

    RegEvent() : type(RegEventType::kCreateKey), timestamp(0),
                 process_id(0), value_type(0), success(true) {}
};

enum class RegThreatType : uint32_t {
    kNone = 0,
    kRunKeyPersistence,         // Run/RunOnce key modification
    kServiceInstall,            // Service creation/modification
    kImageFileExecKey,          // IFEO debugger injection
    kShellExtension,            // Shell extension registration
    kWinlogonModification,      // Winlogon userinit/shell modification
    kBootExecute,               // BootExecute modification
    kSecurityPolicyChange,      // Security policy modification
    kFirewallRuleChange,        // Windows Firewall rule change
    kUACModification,           // UAC settings change
    kDefenderDisable,           // Windows Defender disable
    kAppInitDLL,                // AppInit_DLLs injection
    kWinsockLSP,                // Winsock LSP installation
    kBrowserHelperObject,       // BHO registration
    kFileTypeAssociation,       // File type association hijack
    kContextMenuExtension,      // Context menu handler
    kLast,
};

struct RegThreat {
    RegThreatType   type;
    uint32_t        process_id;
    std::string     process_name;
    uint64_t        timestamp;
    double          confidence;
    std::string     description;
    std::string     evidence;
    std::string     key_path;
    std::string     value_name;
    std::string     mitre_technique;
};

class RegistryMonitor {
public:
    RegistryMonitor();
    ~RegistryMonitor();

    bool Initialize();

    void RecordCreateKey(uint32_t pid, const char* key_path, bool success);
    void RecordOpenKey(uint32_t pid, const char* key_path, bool success);
    void RecordDeleteKey(uint32_t pid, const char* key_path, bool success);
    void RecordSetValue(uint32_t pid, const char* key_path,
                        const char* value_name, uint32_t value_type,
                        const void* data, uint32_t data_size);
    void RecordDeleteValue(uint32_t pid, const char* key_path,
                           const char* value_name, bool success);

    std::vector<RegEvent> GetEvents() const;
    std::vector<RegEvent> GetEventsByProcess(uint32_t pid) const;
    std::vector<RegEvent> GetEventsByKey(const std::string& key_path) const;

    std::vector<RegThreat> DetectThreats() const;
    std::vector<RegThreat> DetectPersistence() const;
    std::vector<RegThreat> DetectSecurityChanges() const;
    std::vector<RegThreat> DetectServiceInstall() const;
    std::vector<RegThreat> DetectInjection() const;

    struct RegAnalysis {
        uint32_t total_events;
        uint32_t keys_created;
        uint32_t keys_deleted;
        uint32_t values_set;
        uint32_t values_deleted;
        uint32_t threat_count;
        bool     has_suspicious_activity;
    };
    RegAnalysis Analyze() const;

    void Clear();

private:
    mutable std::mutex mutex_;
    std::vector<RegEvent> events_;
    bool initialized_;

    void AddEvent(const RegEvent& event);
    bool IsRunKey(const std::string& path) const;
    bool IsServiceKey(const std::string& path) const;
    bool IsSecurityKey(const std::string& path) const;
    bool IsDefenderKey(const std::string& path) const;
    bool IsPersistenceKey(const std::string& path) const;
    bool IsInjectionKey(const std::string& path) const;
    std::string NormalizePath(const std::string& path) const;
};

} // namespace eagle

#endif // EAGLE_REGISTRY_MONITOR_H_
