// eagle_file_monitor.cpp - File system monitoring implementation
//
// SECURITY: This is a DEFENSIVE monitoring module.

#include "eagle_file_monitor.h"
#include "eagle_common.h"
#include <algorithm>
#include <cstring>

namespace eagle {

FileMonitor::FileMonitor() : initialized_(false) {}
FileMonitor::~FileMonitor() { Clear(); }

bool FileMonitor::Initialize() {
    initialized_ = true;
    events_.reserve(4096);
    return true;
}

void FileMonitor::AddEvent(const FileEvent& event) {
    std::lock_guard<std::mutex> lock(mutex_);
    events_.push_back(event);
}

void FileMonitor::RecordCreate(uint32_t pid, const char* path,
                                uint32_t attributes, bool success) {
    FileEvent event;
    event.type = FileEventType::kCreate;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.process_name = GetProcessPath(pid);
    event.file_path = path ? path : "";
    event.attributes = attributes;
    event.success = success;
    AddEvent(event);
}

void FileMonitor::RecordOpen(uint32_t pid, const char* path,
                              uint32_t access_mask, bool success) {
    FileEvent event;
    event.type = FileEventType::kOpen;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.process_name = GetProcessPath(pid);
    event.file_path = path ? path : "";
    event.access_mask = access_mask;
    event.success = success;
    AddEvent(event);
}

void FileMonitor::RecordWrite(uint32_t pid, const char* path,
                               const uint8_t* data, uint64_t size) {
    FileEvent event;
    event.type = FileEventType::kWrite;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.process_name = GetProcessPath(pid);
    event.file_path = path ? path : "";
    event.bytes_written = size;
    event.success = true;

    if (data && size > 0) {
        uint64_t preview_size = std::min(size, uint64_t(256));
        event.data_preview.assign(reinterpret_cast<const char*>(data),
                                   static_cast<size_t>(preview_size));
    }

    AddEvent(event);
}

void FileMonitor::RecordDelete(uint32_t pid, const char* path, bool success) {
    FileEvent event;
    event.type = FileEventType::kDelete;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.process_name = GetProcessPath(pid);
    event.file_path = path ? path : "";
    event.success = success;
    AddEvent(event);
}

void FileMonitor::RecordRename(uint32_t pid, const char* old_path,
                                const char* new_path, bool success) {
    FileEvent event;
    event.type = FileEventType::kRename;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.process_name = GetProcessPath(pid);
    event.file_path = old_path ? old_path : "";
    event.new_path = new_path ? new_path : "";
    event.success = success;
    AddEvent(event);
}

void FileMonitor::RecordDirectory(uint32_t pid, const char* path,
                                   bool is_create) {
    FileEvent event;
    event.type = is_create ? FileEventType::kCreateDirectory
                           : FileEventType::kDeleteDirectory;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.process_name = GetProcessPath(pid);
    event.file_path = path ? path : "";
    event.success = true;
    AddEvent(event);
}

std::vector<FileEvent> FileMonitor::GetEvents() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return events_;
}

std::vector<FileEvent> FileMonitor::GetEventsByProcess(uint32_t pid) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<FileEvent> result;
    for (const auto& e : events_) {
        if (e.process_id == pid) result.push_back(e);
    }
    return result;
}

std::vector<FileEvent> FileMonitor::GetEventsByPath(
    const std::string& path) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<FileEvent> result;
    for (const auto& e : events_) {
        if (e.file_path.find(path) != std::string::npos) {
            result.push_back(e);
        }
    }
    return result;
}

// ---------------------------------------------------------------------------
// Threat detection
// ---------------------------------------------------------------------------

std::vector<FileThreat> FileMonitor::DetectThreats() const {
    std::vector<FileThreat> all;

    auto self_del = DetectSelfDeletion();
    all.insert(all.end(), self_del.begin(), self_del.end());

    auto drops = DetectPayloadDrops();
    all.insert(all.end(), drops.begin(), drops.end());

    auto ransom = DetectRansomware();
    all.insert(all.end(), ransom.begin(), ransom.end());

    auto persist = DetectPersistence();
    all.insert(all.end(), persist.begin(), persist.end());

    auto mass = DetectMassOperations();
    all.insert(all.end(), mass.begin(), mass.end());

    return all;
}

std::vector<FileThreat> FileMonitor::DetectSelfDeletion() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<FileThreat> findings;

    for (const auto& e : events_) {
        if (e.type != FileEventType::kDelete || !e.success) continue;

        std::string proc_path = GetProcessPath(e.process_id);
        if (proc_path.empty()) continue;

        std::string file_lower = e.file_path;
        std::string proc_lower = proc_path;
        std::transform(file_lower.begin(), file_lower.end(),
                       file_lower.begin(), ::tolower);
        std::transform(proc_lower.begin(), proc_lower.end(),
                       proc_lower.begin(), ::tolower);

        if (file_lower == proc_lower) {
            FileThreat threat;
            threat.type = FileThreatType::kSelfDeletion;
            threat.process_id = e.process_id;
            threat.process_name = e.process_name;
            threat.timestamp = e.timestamp;
            threat.confidence = 0.95;
            threat.mitre_technique = "T1070.004";
            threat.description = "Process deleted its own executable: " +
                                e.file_path;
            threat.evidence = "process_path=" + proc_path;
            findings.push_back(threat);
        }
    }

    return findings;
}

std::vector<FileThreat> FileMonitor::DetectPayloadDrops() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<FileThreat> findings;

    for (const auto& e : events_) {
        if (e.type != FileEventType::kCreate || !e.success) continue;

        bool is_pe = IsPEFile(e.file_path.c_str());
        bool is_script = IsScriptFile(e.file_path.c_str());
        bool suspicious_loc = IsSuspiciousLocation(e.file_path.c_str());

        if ((is_pe || is_script) && suspicious_loc) {
            FileThreat threat;
            threat.type = is_pe ? FileThreatType::kPayloadDrop
                               : FileThreatType::kScriptDrop;
            threat.process_id = e.process_id;
            threat.process_name = e.process_name;
            threat.timestamp = e.timestamp;
            threat.confidence = 0.8;
            threat.mitre_technique = "T1105";
            threat.description = "Payload dropped in suspicious location: " +
                                e.file_path;
            threat.evidence = "file=" + e.file_path +
                             ", type=" + (is_pe ? "PE" : "script");
            findings.push_back(threat);
        }
    }

    return findings;
}

std::vector<FileThreat> FileMonitor::DetectRansomware() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<FileThreat> findings;

    // Count mass renames per process (ransomware indicator)
    std::unordered_map<uint32_t, uint32_t> rename_count;
    std::unordered_map<uint32_t, uint32_t> delete_count;
    std::unordered_map<uint32_t, uint32_t> write_count;

    for (const auto& e : events_) {
        if (e.type == FileEventType::kRename) {
            rename_count[e.process_id]++;
        }
        if (e.type == FileEventType::kDelete) {
            delete_count[e.process_id]++;
        }
        if (e.type == FileEventType::kWrite && e.bytes_written > 0) {
            write_count[e.process_id]++;
        }
    }

    for (const auto& pair : rename_count) {
        if (pair.second > 50) {
            FileThreat threat;
            threat.type = FileThreatType::kMassFileRename;
            threat.process_id = pair.first;
            threat.timestamp = GetTickCount64();
            threat.confidence = std::min(0.95, pair.second / 200.0);
            threat.mitre_technique = "T1486";
            threat.description = "Mass file rename detected: " +
                                std::to_string(pair.second) +
                                " files renamed (possible ransomware)";
            threat.evidence = "rename_count=" + std::to_string(pair.second);
            findings.push_back(threat);
        }
    }

    // Check for shadow copy deletion
    for (const auto& e : events_) {
        if (e.type == FileEventType::kDelete) {
            std::string lower = e.file_path;
            std::transform(lower.begin(), lower.end(),
                           lower.begin(), ::tolower);
            if (lower.find("shadow") != std::string::npos ||
                lower.find("\\windows\\system32\\config\\systemprofile") !=
                    std::string::npos) {
                FileThreat threat;
                threat.type = FileThreatType::kShadowCopyDelete;
                threat.process_id = e.process_id;
                threat.process_name = e.process_name;
                threat.timestamp = e.timestamp;
                threat.confidence = 0.9;
                threat.mitre_technique = "T1490";
                threat.description = "Shadow copy or backup deletion: " +
                                    e.file_path;
                findings.push_back(threat);
            }
        }
    }

    return findings;
}

std::vector<FileThreat> FileMonitor::DetectPersistence() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<FileThreat> findings;

    for (const auto& e : events_) {
        if (e.type != FileEventType::kCreate || !e.success) continue;

        if (IsPersistenceLocation(e.file_path.c_str())) {
            FileThreat threat;
            threat.type = FileThreatType::kStartupPersistence;
            threat.process_id = e.process_id;
            threat.process_name = e.process_name;
            threat.timestamp = e.timestamp;
            threat.confidence = 0.8;
            threat.mitre_technique = "T1547.001";
            threat.description = "Persistence file created: " + e.file_path;
            threat.evidence = "path=" + e.file_path;
            findings.push_back(threat);
        }

        // Check for autorun.inf
        std::string lower = e.file_path;
        std::transform(lower.begin(), lower.end(),
                       lower.begin(), ::tolower);
        if (lower.find("autorun.inf") != std::string::npos) {
            FileThreat threat;
            threat.type = FileThreatType::kAutorunCreation;
            threat.process_id = e.process_id;
            threat.process_name = e.process_name;
            threat.timestamp = e.timestamp;
            threat.confidence = 0.9;
            threat.mitre_technique = "T1547.001";
            threat.description = "Autorun.inf created: " + e.file_path;
            findings.push_back(threat);
        }
    }

    return findings;
}

std::vector<FileThreat> FileMonitor::DetectMassOperations() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<FileThreat> findings;

    // Count mass deletes per process
    std::unordered_map<uint32_t, uint32_t> delete_count;
    for (const auto& e : events_) {
        if (e.type == FileEventType::kDelete) {
            delete_count[e.process_id]++;
        }
    }

    for (const auto& pair : delete_count) {
        if (pair.second > 100) {
            FileThreat threat;
            threat.type = FileThreatType::kMassFileDelete;
            threat.process_id = pair.first;
            threat.timestamp = GetTickCount64();
            threat.confidence = std::min(0.9, pair.second / 500.0);
            threat.mitre_technique = "T1485";
            threat.description = "Mass file deletion: " +
                                std::to_string(pair.second) +
                                " files deleted";
            threat.evidence = "delete_count=" + std::to_string(pair.second);
            findings.push_back(threat);
        }
    }

    return findings;
}

FileMonitor::FileAnalysis FileMonitor::Analyze() const {
    std::lock_guard<std::mutex> lock(mutex_);

    FileAnalysis analysis;
    analysis.total_events = static_cast<uint32_t>(events_.size());

    for (const auto& e : events_) {
        switch (e.type) {
            case FileEventType::kCreate:
                analysis.files_created++;
                if (IsPEFile(e.file_path.c_str())) analysis.pe_files_dropped++;
                if (IsScriptFile(e.file_path.c_str())) analysis.script_files_dropped++;
                break;
            case FileEventType::kDelete:
                analysis.files_deleted++;
                break;
            case FileEventType::kWrite:
                analysis.files_modified++;
                break;
            default:
                break;
        }
    }

    analysis.threat_count = 0; // Would call DetectThreats()
    analysis.has_suspicious_activity =
        analysis.pe_files_dropped > 0 ||
        analysis.files_deleted > 50;

    return analysis;
}

void FileMonitor::Clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    events_.clear();
    process_paths_.clear();
}

bool FileMonitor::IsPEFile(const char* path) const {
    std::string ext = GetExtension(path ? path : "");
    std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);
    return ext == ".exe" || ext == ".dll" || ext == ".sys" ||
           ext == ".scr" || ext == ".drv" || ext == ".ocx";
}

bool FileMonitor::IsScriptFile(const char* path) const {
    std::string ext = GetExtension(path ? path : "");
    std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);
    return ext == ".ps1" || ext == ".vbs" || ext == ".js" ||
           ext == ".bat" || ext == ".cmd" || ext == ".wsf" ||
           ext == ".wsh" || ext == ".hta" || ext == ".py" ||
           ext == ".rb" || ext == ".pl";
}

bool FileMonitor::IsSuspiciousLocation(const char* path) const {
    if (!path) return false;
    std::string lower(path);
    std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);

    return lower.find("\\temp\\") != std::string::npos ||
           lower.find("\\tmp\\") != std::string::npos ||
           lower.find("\\appdata\\local\\temp\\") != std::string::npos ||
           lower.find("\\downloads\\") != std::string::npos ||
           lower.find("\\public\\") != std::string::npos ||
           lower.find("\\windows\\tasks\\") != std::string::npos;
}

bool FileMonitor::IsPersistenceLocation(const char* path) const {
    if (!path) return false;
    std::string lower(path);
    std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);

    return lower.find("\\start menu\\programs\\startup\\") != std::string::npos ||
           lower.find("\\appdata\\roaming\\microsoft\\windows\\start menu") != std::string::npos ||
           lower.find("\\programdata\\microsoft\\windows\\start menu") != std::string::npos;
}

std::string FileMonitor::GetExtension(const std::string& path) const {
    size_t dot = path.rfind('.');
    if (dot == std::string::npos) return "";
    return path.substr(dot);
}

std::string FileMonitor::GetProcessPath(uint32_t pid) const {
    auto it = process_paths_.find(pid);
    if (it != process_paths_.end()) return it->second;
    return "";
}

} // namespace eagle
