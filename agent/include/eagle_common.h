// eagle_common.h - shared types for the EagleSandbox guest monitoring agent.
//
// This agent is an ORIGINAL clean-room implementation written for EagleSandbox.
// It does not contain, derive from, or imitate any third-party sandbox agent
// source code or coding style. The design is independently authored.
#pragma once

#include <cstdint>
#include <string>

namespace eagle {

// Behavior categories emitted by the agent. They mirror the wire protocol used
// by the Go control plane (see internal/proto).
enum class Category : int {
    Process,
    File,
    Registry,
    Network,
    Thread,
    Memory,
    Service,
    Wmi,
    Module,
    Sync,
    Misc
};

// A single observed action. Flat layout keeps JSON serialization trivial.
struct Event {
    int64_t seq = 0;
    int64_t ts = 0;       // unix microseconds
    Category category = Category::Misc;
    std::string api;
    uint32_t pid = 0;
    uint32_t ppid = 0;
    std::string pname;
    std::string action;
    std::string target;
    std::string detail;
    bool ok = true;
};

// Runtime configuration supplied to the agent (environment / ini file).
struct Config {
    std::string server = "http://127.0.0.1:8080";
    std::string task_id = "unknown";
    std::string agent_id = "eagle-agent";
};

const char* category_to_str(Category c);

// Convert a UTF-16 string to UTF-8 (used for JSON field values).
std::string wstring_to_utf8(const wchar_t* s, size_t len);
std::string wstring_to_utf8(const std::wstring& s);

}  // namespace eagle
