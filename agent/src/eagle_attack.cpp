// eagle_attack.cpp - original MITRE ATT&CK technique tagging.
//
// See eagle_attack.h for the compliance note. The table below is an original
// mapping from monitored behavior to public MITRE ATT&CK technique identifiers.
// Technique IDs/names are factual references to the public ATT&CK framework.
#define _WIN32_WINNT 0x0601
#include "eagle_attack.h"

#include <cstring>
#include <cctype>

namespace eagle {
namespace {

// Entry binds a monitored API (case-insensitive) to an ATT&CK technique.
struct Entry {
    const char* api;      // intercepted routine name (lowercased at runtime)
    const char* id;       // ATT&CK technique id
    const char* name;     // ATT&CK technique name
};

// Monitored routine -> ATT&CK technique. First match wins.
const Entry kByAPI[] = {
    // Process injection / code loading (T1055 family)
    {"createremotethread", "T1055.002", "Process Injection: CreateRemoteThread"},
    {"ntcreatethreadex",   "T1055.002", "Process Injection: CreateRemoteThread"},
    {"queueuserapc",       "T1055.004", "Process Injection: Thread Local Storage/APC"},
    {"virtualallocex",     "T1055",     "Process Injection"},
    {"writeprocessmemory", "T1055",     "Process Injection"},
    {"ntwritevirtualmemory","T1055",    "Process Injection"},
    {"setwindowshookexw",  "T1055",     "Process Injection"},
    {"createprocesswithtokenw","T1134","Access Token Manipulation"},
    // System binary proxy execution (T1218 family)
    {"rundll32",           "T1218.011", "System Binary Proxy Execution: Rundll32"},
    {"regsvr32",           "T1218.010", "System Binary Proxy Execution: Regsvr32"},
    {"mshta",              "T1218.005", "System Binary Proxy Execution: Mshta"},
    // Command & scripting interpreters (T1059 family)
    {"powershell",         "T1059.001", "Command and Scripting Interpreter: PowerShell"},
    {"cmd",                "T1059.003", "Command and Scripting Interpreter: Windows Command Shell"},
    {"wscript",            "T1059.005", "Command and Scripting Interpreter: Visual Basic"},
    {"cscript",            "T1059.005", "Command and Scripting Interpreter: Visual Basic"},
    // Discovery / sandbox-evasion helpers
    {"isdebuggerpresent",  "T1622",     "Debugger Evasion"},
    {"checkremotedebuggerpresent","T1622","Debugger Evasion"},
    {"outputdebugstringw", "T1622",     "Debugger Evasion"},
    {"ntqueryinformationprocess","T1622","Debugger Evasion"},
    {"rdtsc",              "T1497.003", "Virtualization/Sandbox Evasion: Time Based"},
    {"queryperformancecounter","T1497.003","Virtualization/Sandbox Evasion: Time Based"},
    {"gettickcount",       "T1497.003", "Virtualization/Sandbox Evasion: Time Based"},
    {"getadaptersinfo",    "T1497.001", "Virtualization/Sandbox Evasion: System Checks"},
    {"getadaptersaddresses","T1497.001","Virtualization/Sandbox Evasion: System Checks"},
    // Credential / tooling discovery (T1003 / T1082)
    {"openprocess",        "T1003",     "OS Credential Dumping (contextual)"},
    // Ingress / C2 (T1105 / T1071)
    {"urldownloadtofilew", "T1105",     "Ingress Tool Transfer"},
    {"winhttpsendrequest", "T1071.001", "Application Layer Protocol: Web Protocols"},
    {"internetopenurlw",   "T1071.001", "Application Layer Protocol: Web Protocols"},
    // Inhibit system recovery (T1490)
    {"vssadmin",           "T1490",     "Inhibit System Recovery"},
    // Persistence (T1547 / T1543)
    {"createservicew",     "T1543.003", "Create or Modify System Process: Windows Service"},
};

// A few target-string heuristics augment the API-based table. These catch the
// case where the *child* image (a script interpreter / proxy binary) appears in
// a process-creation command line, or where a host/tool name reveals intent.
const Entry kByTarget[] = {
    {"powershell.exe",     "T1059.001", "Command and Scripting Interpreter: PowerShell"},
    {"cmd.exe",            "T1059.003", "Command and Scripting Interpreter: Windows Command Shell"},
    {"wscript.exe",        "T1059.005", "Command and Scripting Interpreter: Visual Basic"},
    {"cscript.exe",        "T1059.005", "Command and Scripting Interpreter: Visual Basic"},
    {"rundll32",           "T1218.011", "System Binary Proxy Execution: Rundll32"},
    {"regsvr32",           "T1218.010", "System Binary Proxy Execution: Regsvr32"},
    {"mshta",              "T1218.005", "System Binary Proxy Execution: Mshta"},
    {"vssadmin",           "T1490",     "Inhibit System Recovery"},
    {"shadow",             "T1490",     "Inhibit System Recovery"},
    {"lsass",              "T1003.001", "OS Credential Dumping: LSASS Memory"},
    {"schtasks",           "T1053.005", "Scheduled Task/Job: Scheduled Task"},
    {"at.exe",             "T1053.002", "Scheduled Task/Job: At"},
};

const char* kNameByID[][2] = {
    {"T1055",    "Process Injection"},
    {"T1055.002","Process Injection: CreateRemoteThread"},
    {"T1055.004","Process Injection: APC"},
    {"T1134",    "Access Token Manipulation"},
    {"T1218",    "System Binary Proxy Execution"},
    {"T1218.005","System Binary Proxy Execution: Mshta"},
    {"T1218.010","System Binary Proxy Execution: Regsvr32"},
    {"T1218.011","System Binary Proxy Execution: Rundll32"},
    {"T1059",    "Command and Scripting Interpreter"},
    {"T1059.001","Command and Scripting Interpreter: PowerShell"},
    {"T1059.003","Command and Scripting Interpreter: Windows Command Shell"},
    {"T1059.005","Command and Scripting Interpreter: Visual Basic"},
    {"T1622",    "Debugger Evasion"},
    {"T1497.001","Virtualization/Sandbox Evasion: System Checks"},
    {"T1497.002","Virtualization/Sandbox Evasion: User Activity"},
    {"T1497.003","Virtualization/Sandbox Evasion: Time Based"},
    {"T1082",    "System Information Discovery"},
    {"T1003",    "OS Credential Dumping"},
    {"T1003.001","OS Credential Dumping: LSASS Memory"},
    {"T1105",    "Ingress Tool Transfer"},
    {"T1071.001","Application Layer Protocol: Web Protocols"},
    {"T1490",    "Inhibit System Recovery"},
    {"T1543.003","Create or Modify System Process: Windows Service"},
    {"T1547.001","Boot or Logon Autostart: Registry Run Keys"},
    {"T1053.002","Scheduled Task/Job: At"},
    {"T1053.005","Scheduled Task/Job: Scheduled Task"},
    {"T1486",    "Data Encrypted for Impact"},
};

inline char lower(unsigned char c) { return (char)::tolower(c); }

bool ieq(const char* a, const char* b) {
    if (!a || !b) return false;
    while (*a && *b) {
        if (lower((unsigned char)*a) != lower((unsigned char)*b)) return false;
        ++a; ++b;
    }
    return *a == *b;
}

}  // namespace

std::string TechniqueFor(const char* api, const char* category,
                         const char* action, const char* target,
                         const char* detail) {
    // 1) API-name table (covers the common, unambiguous cases).
    if (api) {
        for (const auto& e : kByAPI) {
            if (ieq(api, e.api)) return e.id;
        }
    }
    // 2) Registry Run-key persistence (T1547.001) by action on the Run path.
    if (category && ieq(category, "registry") && action &&
        ieq(action, "setvalue") && target &&
        strstr(target, "CurrentVersion\\Run") != nullptr) {
        return "T1547.001";
    }
    // 3) WMI system-information discovery (T1082) when enumerating firmware /
    // baseboard / disk identifiers that reveal the environment.
    if (category && ieq(category, "wmi") && target &&
        (strstr(target, "Win32_BIOS") != nullptr ||
         strstr(target, "Win32_BaseBoard") != nullptr ||
         strstr(target, "Win32_DiskDrive") != nullptr ||
         strstr(target, "csproduct") != nullptr ||
         strstr(target, "serialnumber") != nullptr)) {
        return "T1082";
    }
    // 4) Target/detail heuristics: child interpreters in command lines, host /
    // tool names, etc.
    const char* haystacks[2] = {target, detail};
    for (const char* h : haystacks) {
        if (!h) continue;
        for (const auto& e : kByTarget) {
            if (strstr(h, e.api) != nullptr) return e.id;
        }
    }
    return "";
}

const char* TechniqueName(const char* technique_id) {
    if (!technique_id) return "";
    for (const auto& p : kNameByID) {
        if (ieq(technique_id, p[0])) return p[1];
    }
    return "";
}

}  // namespace eagle
