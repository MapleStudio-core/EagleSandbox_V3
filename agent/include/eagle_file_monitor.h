// eagle_file_monitor.h - File system monitoring for EagleSandbox agent
//
// Monitors file operations including creation, modification, deletion,
// and access patterns. Detects suspicious file operations like self-deletion,
// payload dropping, and file encryption (ransomware behavior).
//
// SECURITY: This is a DEFENSIVE monitoring module.
#pragma once

#ifndef EAGLE_FILE_MONITOR_H_
#define EAGLE_FILE_MONITOR_H_

#include <Windows.h>
#include <cstdint>
#include <string>
#include <vector>
#include <mutex>
#include <unordered_map>
#include <unordered_set>

namespace eagle {

// ---------------------------------------------------------------------------
// File event types
// ---------------------------------------------------------------------------

enum class FileEventType : uint32_t {
    kCreate = 0,
    kOpen,
    kRead,
    kWrite,
    kDelete,
    kRename,
    kCopy,
    kMove,
    kSetAttributes,
    kSetSecurity,
    kCreateDirectory,
    kDeleteDirectory,
    kEnumerateDirectory,
    kSetTimestamp,
    kMapFile,
    kLast,
};

// ---------------------------------------------------------------------------
// File event record
// ---------------------------------------------------------------------------

struct FileEvent {
    FileEventType   type;
    uint64_t        timestamp;
    uint32_t        process_id;
    std::string     process_name;
    std::string     file_path;
    std::string     new_path;       // For rename/move
    uint64_t        file_size;
    uint32_t        attributes;
    uint32_t        access_mask;
    uint64_t        bytes_written;
    uint64_t        bytes_read;
    std::string     data_preview;   // First 256 bytes of write data
    bool            success;
    std::string     extra;

    FileEvent() : type(FileEventType::kCreate), timestamp(0),
                  process_id(0), file_size(0), attributes(0),
                  access_mask(0), bytes_written(0), bytes_read(0),
                  success(true) {}
};

// ---------------------------------------------------------------------------
// File threat types
// ---------------------------------------------------------------------------

enum class FileThreatType : uint32_t {
    kNone = 0,
    kSelfDeletion,          // Process deletes its own executable
    kPayloadDrop,           // Dropping executable payloads
    kRansomwareEncrypt,     // Mass file encryption
    kAutorunCreation,       // Creating autorun.inf
    kStartupPersistence,    // Writing to Startup folder
    kScheduledTaskFile,     // Creating scheduled task XML
    kServiceBinary,         // Installing service binary
    kDriverDrop,            // Dropping driver files
    kTempPayload,           // Executing from temp directory
    kPEInNonPELocation,     // PE file in unexpected location
    kScriptDrop,            // Dropping script files (PS1, VBS, etc.)
    kMassFileDelete,        // Deleting many files rapidly
    kMassFileRename,        // Renaming many files (ransomware)
    kShadowCopyDelete,      // Deleting shadow copies
    kBackupDeletion,        // Deleting backup files
    kLast,
};

struct FileThreat {
    FileThreatType  type;
    uint32_t        process_id;
    std::string     process_name;
    uint64_t        timestamp;
    double          confidence;
    std::string     description;
    std::string     evidence;
    std::string     mitre_technique;
};

// ---------------------------------------------------------------------------
// FileMonitor class
// ---------------------------------------------------------------------------

class FileMonitor {
public:
    FileMonitor();
    ~FileMonitor();

    bool Initialize();

    // Record file events
    void RecordCreate(uint32_t pid, const char* path, uint32_t attributes,
                      bool success);
    void RecordOpen(uint32_t pid, const char* path, uint32_t access_mask,
                    bool success);
    void RecordWrite(uint32_t pid, const char* path,
                     const uint8_t* data, uint64_t size);
    void RecordDelete(uint32_t pid, const char* path, bool success);
    void RecordRename(uint32_t pid, const char* old_path,
                      const char* new_path, bool success);
    void RecordDirectory(uint32_t pid, const char* path, bool is_create);

    // Get events
    std::vector<FileEvent> GetEvents() const;
    std::vector<FileEvent> GetEventsByProcess(uint32_t pid) const;
    std::vector<FileEvent> GetEventsByPath(const std::string& path) const;

    // Threat detection
    std::vector<FileThreat> DetectThreats() const;
    std::vector<FileThreat> DetectSelfDeletion() const;
    std::vector<FileThreat> DetectPayloadDrops() const;
    std::vector<FileThreat> DetectRansomware() const;
    std::vector<FileThreat> DetectPersistence() const;
    std::vector<FileThreat> DetectMassOperations() const;

    // Analysis
    struct FileAnalysis {
        uint32_t total_events;
        uint32_t files_created;
        uint32_t files_deleted;
        uint32_t files_modified;
        uint32_t pe_files_dropped;
        uint32_t script_files_dropped;
        uint32_t threat_count;
        bool     has_suspicious_activity;
        std::vector<std::string> findings;
    };
    FileAnalysis Analyze() const;

    void Clear();

private:
    mutable std::mutex mutex_;
    std::vector<FileEvent> events_;
    std::unordered_map<uint32_t, std::string> process_paths_; // PID -> exe path
    bool initialized_;

    void AddEvent(const FileEvent& event);
    bool IsPEFile(const char* path) const;
    bool IsScriptFile(const char* path) const;
    bool IsSuspiciousLocation(const char* path) const;
    bool IsPersistenceLocation(const char* path) const;
    std::string GetExtension(const std::string& path) const;
    std::string GetProcessPath(uint32_t pid) const;
};

} // namespace eagle

#endif // EAGLE_FILE_MONITOR_H_
