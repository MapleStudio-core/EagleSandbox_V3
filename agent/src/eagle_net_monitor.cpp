// eagle_net_monitor.cpp - Network traffic monitoring implementation
//
// SECURITY: This is a DEFENSIVE monitoring module.

#include "eagle_net_monitor.h"
#include "eagle_common.h"
#include <algorithm>
#include <cstring>
#include <cmath>
#include <sstream>

namespace eagle {

NetMonitor::NetMonitor() : initialized_(false) {}
NetMonitor::~NetMonitor() { Clear(); }

bool NetMonitor::Initialize() {
    initialized_ = true;
    events_.reserve(4096);
    return true;
}

void NetMonitor::AddEvent(const NetEvent& event) {
    std::lock_guard<std::mutex> lock(mutex_);
    events_.push_back(event);

    // Track unique IPs and domains
    if (!event.remote_addr.empty()) {
        unique_ips_.insert(event.remote_addr);
    }
    if (!event.dns_query.empty()) {
        unique_domains_.insert(event.dns_query);
        dns_query_count_[event.dns_query]++;
    }
    if (!event.http_host.empty()) {
        unique_domains_.insert(event.http_host);
    }
    if (!event.tls_sni.empty()) {
        unique_domains_.insert(event.tls_sni);
    }
}

void NetMonitor::RecordSocketCreate(uint32_t pid, uint64_t handle,
                                     SocketType type) {
    NetEvent event;
    event.type = NetEventType::kSocketCreate;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.socket_handle = handle;
    event.socket_type = type;
    event.success = true;

    AddEvent(event);

    std::lock_guard<std::mutex> lock(mutex_);
    auto& conn = connections_[handle];
    conn.socket_handle = handle;
    conn.process_id = pid;
    conn.type = type;
    conn.create_time = event.timestamp;
    conn.is_active = true;
}

void NetMonitor::RecordSocketConnect(uint32_t pid, uint64_t handle,
                                      const char* remote_addr,
                                      uint16_t remote_port, bool success) {
    NetEvent event;
    event.type = NetEventType::kSocketConnect;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.socket_handle = handle;
    event.remote_addr = remote_addr ? remote_addr : "";
    event.remote_port = remote_port;
    event.success = success;

    AddEvent(event);

    std::lock_guard<std::mutex> lock(mutex_);
    auto it = connections_.find(handle);
    if (it != connections_.end()) {
        it->second.remote_addr = event.remote_addr;
        it->second.remote_port = remote_port;
        it->second.state = success ? ConnectionState::kEstablished
                                   : ConnectionState::kClosed;
        it->second.last_activity = event.timestamp;
    }
}

void NetMonitor::RecordSocketBind(uint32_t pid, uint64_t handle,
                                   const char* local_addr,
                                   uint16_t local_port) {
    NetEvent event;
    event.type = NetEventType::kSocketBind;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.socket_handle = handle;
    event.local_addr = local_addr ? local_addr : "";
    event.local_port = local_port;
    event.success = true;

    AddEvent(event);

    std::lock_guard<std::mutex> lock(mutex_);
    auto it = connections_.find(handle);
    if (it != connections_.end()) {
        it->second.local_addr = event.local_addr;
        it->second.local_port = local_port;
        it->second.state = ConnectionState::kListen;
    }
}

void NetMonitor::RecordSocketSend(uint32_t pid, uint64_t handle,
                                   const uint8_t* data, uint32_t size) {
    NetEvent event;
    event.type = NetEventType::kSocketSend;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.socket_handle = handle;
    event.bytes_sent = size;
    event.success = true;

    // Capture data preview (first 256 bytes)
    if (data && size > 0) {
        uint32_t preview_size = std::min(size, 256u);
        event.data_preview.assign(reinterpret_cast<const char*>(data),
                                   preview_size);
    }

    AddEvent(event);

    std::lock_guard<std::mutex> lock(mutex_);
    auto it = connections_.find(handle);
    if (it != connections_.end()) {
        it->second.bytes_sent += size;
        it->second.send_count++;
        it->second.last_activity = event.timestamp;
    }
}

void NetMonitor::RecordSocketRecv(uint32_t pid, uint64_t handle,
                                   const uint8_t* data, uint32_t size) {
    NetEvent event;
    event.type = NetEventType::kSocketRecv;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.socket_handle = handle;
    event.bytes_recv = size;
    event.success = true;

    if (data && size > 0) {
        uint32_t preview_size = std::min(size, 256u);
        event.data_preview.assign(reinterpret_cast<const char*>(data),
                                   preview_size);
    }

    AddEvent(event);

    std::lock_guard<std::mutex> lock(mutex_);
    auto it = connections_.find(handle);
    if (it != connections_.end()) {
        it->second.bytes_recv += size;
        it->second.recv_count++;
        it->second.last_activity = event.timestamp;
    }
}

void NetMonitor::RecordSocketClose(uint32_t pid, uint64_t handle) {
    NetEvent event;
    event.type = NetEventType::kSocketClose;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.socket_handle = handle;
    event.success = true;

    AddEvent(event);

    std::lock_guard<std::mutex> lock(mutex_);
    auto it = connections_.find(handle);
    if (it != connections_.end()) {
        it->second.is_active = false;
        it->second.state = ConnectionState::kClosed;
    }
}

void NetMonitor::RecordDNSQuery(uint32_t pid, const char* query,
                                 uint16_t type) {
    NetEvent event;
    event.type = NetEventType::kDNSSend;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.dns_query = query ? query : "";
    event.dns_type = type;
    event.protocol = "DNS";
    event.success = true;

    AddEvent(event);
}

void NetMonitor::RecordDNSResponse(uint32_t pid, const char* query,
                                    const char* response) {
    NetEvent event;
    event.type = NetEventType::kDNSRecv;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.dns_query = query ? query : "";
    event.dns_response = response ? response : "";
    event.protocol = "DNS";
    event.success = true;

    AddEvent(event);
}

void NetMonitor::RecordHTTPConnect(uint32_t pid, const char* host,
                                    uint16_t port, bool use_tls) {
    NetEvent event;
    event.type = NetEventType::kHTTPConnect;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.http_host = host ? host : "";
    event.remote_port = port;
    event.protocol = use_tls ? "HTTPS" : "HTTP";
    event.success = true;

    AddEvent(event);
}

void NetMonitor::RecordHTTPRequest(uint32_t pid, const char* method,
                                    const char* url, const char* host,
                                    const char* user_agent) {
    NetEvent event;
    event.type = NetEventType::kHTTPRequest;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.http_method = method ? method : "";
    event.http_url = url ? url : "";
    event.http_host = host ? host : "";
    event.http_user_agent = user_agent ? user_agent : "";
    event.protocol = "HTTP";
    event.success = true;

    AddEvent(event);
}

void NetMonitor::RecordHTTPResponse(uint32_t pid, uint16_t status,
                                     const uint8_t* body,
                                     uint32_t body_size) {
    NetEvent event;
    event.type = NetEventType::kHTTPResponse;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.http_status = status;
    event.bytes_recv = body_size;
    event.protocol = "HTTP";
    event.success = true;

    if (body && body_size > 0) {
        uint32_t preview_size = std::min(body_size, 256u);
        event.data_preview.assign(reinterpret_cast<const char*>(body),
                                   preview_size);
    }

    AddEvent(event);
}

void NetMonitor::RecordTLSHandshake(uint32_t pid, const char* sni,
                                     const char* version,
                                     const char* cipher) {
    NetEvent event;
    event.type = NetEventType::kTLSHandshake;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.tls_sni = sni ? sni : "";
    event.tls_version = version ? version : "";
    event.tls_cipher = cipher ? cipher : "";
    event.protocol = "TLS";
    event.success = true;

    AddEvent(event);
}

void NetMonitor::RecordTLSCertificate(uint32_t pid, const char* subject,
                                       const char* issuer,
                                       const char* hash) {
    NetEvent event;
    event.type = NetEventType::kTLSCertificate;
    event.timestamp = GetTickCount64();
    event.process_id = pid;
    event.tls_cert_subject = subject ? subject : "";
    event.tls_cert_issuer = issuer ? issuer : "";
    event.tls_cert_hash = hash ? hash : "";
    event.protocol = "TLS";
    event.success = true;

    AddEvent(event);
}

std::vector<NetEvent> NetMonitor::GetEvents() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return events_;
}

std::vector<ConnectionInfo> NetMonitor::GetConnections() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<ConnectionInfo> result;
    result.reserve(connections_.size());
    for (const auto& pair : connections_) {
        result.push_back(pair.second);
    }
    return result;
}

std::vector<ConnectionInfo> NetMonitor::GetActiveConnections() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<ConnectionInfo> result;
    for (const auto& pair : connections_) {
        if (pair.second.is_active) result.push_back(pair.second);
    }
    return result;
}

// ---------------------------------------------------------------------------
// Threat detection
// ---------------------------------------------------------------------------

std::vector<NetThreat> NetMonitor::DetectThreats() const {
    std::vector<NetThreat> all;

    auto c2 = DetectC2Beacons();
    all.insert(all.end(), c2.begin(), c2.end());

    auto exfil = DetectDataExfiltration();
    all.insert(all.end(), exfil.begin(), exfil.end());

    auto dns = DetectDNSTunneling();
    all.insert(all.end(), dns.begin(), dns.end());

    auto scan = DetectPortScanning();
    all.insert(all.end(), scan.begin(), scan.end());

    auto shell = DetectReverseShells();
    all.insert(all.end(), shell.begin(), shell.end());

    auto mining = DetectCryptomining();
    all.insert(all.end(), mining.begin(), mining.end());

    auto tor = DetectTorConnections();
    all.insert(all.end(), tor.begin(), tor.end());

    auto dga = DetectDGADomains();
    all.insert(all.end(), dga.begin(), dga.end());

    return all;
}

std::vector<NetThreat> NetMonitor::DetectC2Beacons() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<NetThreat> findings;

    // Group connections by (process, remote_addr, remote_port)
    struct BeaconKey {
        uint32_t pid;
        std::string addr;
        uint16_t port;
        bool operator==(const BeaconKey& o) const {
            return pid == o.pid && addr == o.addr && port == o.port;
        }
    };
    struct BeaconKeyHash {
        size_t operator()(const BeaconKey& k) const {
            return std::hash<uint32_t>()(k.pid) ^
                   std::hash<std::string>()(k.addr) ^
                   std::hash<uint16_t>()(k.port);
        }
    };

    std::unordered_map<BeaconKey, std::vector<uint64_t>, BeaconKeyHash> beacon_times;

    for (const auto& e : events_) {
        if (e.type == NetEventType::kSocketConnect && e.success) {
            BeaconKey key{e.process_id, e.remote_addr, e.remote_port};
            beacon_times[key].push_back(e.timestamp);
        }
    }

    // Check for regular intervals (beacon pattern)
    for (const auto& pair : beacon_times) {
        const auto& times = pair.second;
        if (times.size() < 3) continue;

        // Calculate intervals
        std::vector<int64_t> intervals;
        for (size_t i = 1; i < times.size(); i++) {
            intervals.push_back(static_cast<int64_t>(times[i]) -
                               static_cast<int64_t>(times[i - 1]));
        }

        // Check if intervals are regular (within 20% variance)
        if (intervals.empty()) continue;

        int64_t avg = 0;
        for (auto iv : intervals) avg += iv;
        avg /= static_cast<int64_t>(intervals.size());

        if (avg < 1000) continue; // Skip very fast connections

        int regular_count = 0;
        for (auto iv : intervals) {
            if (std::abs(iv - avg) < avg * 0.2) regular_count++;
        }

        double regularity = static_cast<double>(regular_count) /
                           static_cast<double>(intervals.size());

        if (regularity > 0.7 && times.size() >= 4) {
            NetThreat threat;
            threat.type = NetThreatType::kC2Communication;
            threat.process_id = pair.first.pid;
            threat.timestamp = times[0];
            threat.confidence = regularity * 0.9;
            threat.remote_addr = pair.first.addr;
            threat.remote_port = pair.first.port;
            threat.mitre_technique = "T1071";
            threat.description = "C2 beacon detected: regular connection "
                                "pattern to " + pair.first.addr + ":" +
                                std::to_string(pair.first.port) +
                                " (interval ~" + std::to_string(avg) + "ms)";
            threat.evidence = "Connections: " + std::to_string(times.size()) +
                             ", Regularity: " +
                             std::to_string(static_cast<int>(regularity * 100)) + "%";
            findings.push_back(threat);
        }
    }

    return findings;
}

std::vector<NetThreat> NetMonitor::DetectDataExfiltration() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<NetThreat> findings;

    // Check for large outbound data transfers
    for (const auto& pair : connections_) {
        const auto& conn = pair.second;
        if (!conn.is_active) continue;

        // Large outbound transfer (> 10MB)
        if (conn.bytes_sent > 10 * 1024 * 1024) {
            NetThreat threat;
            threat.type = NetThreatType::kDataExfiltration;
            threat.process_id = conn.process_id;
            threat.timestamp = conn.create_time;
            threat.confidence = std::min(0.9,
                static_cast<double>(conn.bytes_sent) / (100.0 * 1024 * 1024));
            threat.remote_addr = conn.remote_addr;
            threat.remote_port = conn.remote_port;
            threat.mitre_technique = "T1041";
            threat.description = "Large data exfiltration: " +
                                std::to_string(conn.bytes_sent / 1024) +
                                " KB sent to " + conn.remote_addr;
            threat.evidence = "bytes_sent=" + std::to_string(conn.bytes_sent);
            findings.push_back(threat);
        }
    }

    return findings;
}

std::vector<NetThreat> NetMonitor::DetectDNSTunneling() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<NetThreat> findings;

    // Check for high entropy DNS queries (data encoded in subdomain)
    for (const auto& pair : dns_query_count_) {
        const std::string& domain = pair.first;
        uint32_t count = pair.second;

        // High entropy in DNS label
        double entropy = CalculateEntropy(domain);
        if (entropy > 3.5 && domain.length() > 30) {
            NetThreat threat;
            threat.type = NetThreatType::kDNSTunneling;
            threat.timestamp = GetTickCount64();
            threat.confidence = std::min(0.9, entropy / 5.0);
            threat.mitre_technique = "T1048.003";
            threat.description = "DNS tunneling: high entropy domain query '" +
                                domain + "' (entropy=" +
                                std::to_string(entropy) + ")";
            threat.evidence = "domain=" + domain +
                             ", entropy=" + std::to_string(entropy) +
                             ", queries=" + std::to_string(count);
            findings.push_back(threat);
        }

        // Excessive queries to same domain
        if (count > 50) {
            NetThreat threat;
            threat.type = NetThreatType::kDNSTunneling;
            threat.timestamp = GetTickCount64();
            threat.confidence = std::min(0.8, count / 200.0);
            threat.mitre_technique = "T1071.004";
            threat.description = "Excessive DNS queries: " +
                                std::to_string(count) + " queries to " + domain;
            threat.evidence = "domain=" + domain +
                             ", count=" + std::to_string(count);
            findings.push_back(threat);
        }
    }

    return findings;
}

std::vector<NetThreat> NetMonitor::DetectPortScanning() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<NetThreat> findings;

    // Group connections by (process, remote_addr)
    std::unordered_map<std::string, std::unordered_set<uint16_t>> port_targets;

    for (const auto& e : events_) {
        if (e.type == NetEventType::kSocketConnect && e.success) {
            std::string key = std::to_string(e.process_id) + ":" + e.remote_addr;
            port_targets[key].insert(e.remote_port);
        }
    }

    for (const auto& pair : port_targets) {
        if (pair.second.size() > 10) { // More than 10 different ports
            // Parse PID from key
            uint32_t pid = std::stoul(pair.first.substr(0,
                pair.first.find(':')));

            NetThreat threat;
            threat.type = NetThreatType::kPortScanning;
            threat.process_id = pid;
            threat.timestamp = GetTickCount64();
            threat.confidence = std::min(0.9, pair.second.size() / 100.0);
            threat.mitre_technique = "T1046";
            threat.description = "Port scanning: " +
                                std::to_string(pair.second.size()) +
                                " different ports on same host";
            threat.evidence = "target=" + pair.first +
                             ", ports=" + std::to_string(pair.second.size());
            findings.push_back(threat);
        }
    }

    return findings;
}

std::vector<NetThreat> NetMonitor::DetectReverseShells() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<NetThreat> findings;

    // Reverse shell indicators:
    // 1. Process connects to remote, then sends/receives interactive data
    // 2. Connection to common reverse shell ports (4444, 5555, 8888, etc.)
    // 3. cmd.exe/powershell.exe making outbound connections

    for (const auto& pair : connections_) {
        const auto& conn = pair.second;
        if (!conn.is_active || conn.remote_addr.empty()) continue;

        bool suspicious = false;
        std::string reason;

        // Check for suspicious process names
        std::string proc_lower = conn.process_name;
        std::transform(proc_lower.begin(), proc_lower.end(),
                       proc_lower.begin(), ::tolower);

        if (proc_lower.find("cmd") != std::string::npos ||
            proc_lower.find("powershell") != std::string::npos ||
            proc_lower.find("pwsh") != std::string::npos ||
            proc_lower.find("bash") != std::string::npos ||
            proc_lower.find("sh") != std::string::npos) {
            if (conn.bytes_sent > 100 || conn.bytes_recv > 100) {
                suspicious = true;
                reason = "Shell process with outbound connection";
            }
        }

        // Check for common reverse shell ports
        if (IsKnownBadPort(conn.remote_port)) {
            suspicious = true;
            reason = "Connection to known reverse shell port " +
                    std::to_string(conn.remote_port);
        }

        if (suspicious) {
            NetThreat threat;
            threat.type = NetThreatType::kReverseShell;
            threat.process_id = conn.process_id;
            threat.process_name = conn.process_name;
            threat.timestamp = conn.create_time;
            threat.confidence = 0.85;
            threat.remote_addr = conn.remote_addr;
            threat.remote_port = conn.remote_port;
            threat.mitre_technique = "T1059";
            threat.description = "Possible reverse shell: " + reason +
                                " to " + conn.remote_addr + ":" +
                                std::to_string(conn.remote_port);
            threat.evidence = reason;
            findings.push_back(threat);
        }
    }

    return findings;
}

std::vector<NetThreat> NetMonitor::DetectCryptomining() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<NetThreat> findings;

    // Known mining pool ports and domains
    static const std::unordered_set<uint16_t> mining_ports = {
        3333, 3334, 3335, 3336, 3337, 3338, 3339, 3340,
        4444, 5555, 5556, 5557, 5558, 5559, 5560,
        7777, 7778, 7779, 7780,
        8888, 8889, 8890, 8891,
        9999, 14433, 14444, 45560, 45700
    };

    for (const auto& pair : connections_) {
        const auto& conn = pair.second;
        if (!conn.is_active) continue;

        if (mining_ports.count(conn.remote_port)) {
            NetThreat threat;
            threat.type = NetThreatType::kCryptomining;
            threat.process_id = conn.process_id;
            threat.process_name = conn.process_name;
            threat.timestamp = conn.create_time;
            threat.confidence = 0.7;
            threat.remote_addr = conn.remote_addr;
            threat.remote_port = conn.remote_port;
            threat.mitre_technique = "T1496";
            threat.description = "Possible cryptomining: connection to "
                                "mining pool port " +
                                std::to_string(conn.remote_port);
            threat.evidence = "port=" + std::to_string(conn.remote_port);
            findings.push_back(threat);
        }
    }

    return findings;
}

std::vector<NetThreat> NetMonitor::DetectTorConnections() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<NetThreat> findings;

    // Known Tor ports
    static const std::unordered_set<uint16_t> tor_ports = {9001, 9030, 9050, 9051, 9150};

    for (const auto& pair : connections_) {
        const auto& conn = pair.second;
        if (!conn.is_active) continue;

        if (tor_ports.count(conn.remote_port)) {
            NetThreat threat;
            threat.type = NetThreatType::kTorConnection;
            threat.process_id = conn.process_id;
            threat.process_name = conn.process_name;
            threat.timestamp = conn.create_time;
            threat.confidence = 0.8;
            threat.remote_addr = conn.remote_addr;
            threat.remote_port = conn.remote_port;
            threat.mitre_technique = "T1090.003";
            threat.description = "Tor network connection detected on port " +
                                std::to_string(conn.remote_port);
            findings.push_back(threat);
        }
    }

    return findings;
}

std::vector<NetThreat> NetMonitor::DetectDGADomains() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<NetThreat> findings;

    for (const auto& pair : unique_domains_) {
        const std::string& domain = pair;

        // DGA detection: high entropy, no common TLD patterns,
        // random-looking subdomain
        double entropy = CalculateEntropy(domain);
        bool has_numbers = false, has_letters = false;
        int digit_count = 0, consonant_count = 0;

        for (char c : domain) {
            if (c >= '0' && c <= '9') { has_numbers = true; digit_count++; }
            if (c >= 'a' && c <= 'z') has_letters = true;
            if (c == 'b' || c == 'c' || c == 'd' || c == 'f' ||
                c == 'g' || c == 'h' || c == 'j' || c == 'k' ||
                c == 'l' || c == 'm' || c == 'n' || c == 'p' ||
                c == 'q' || c == 'r' || c == 's' || c == 't' ||
                c == 'v' || c == 'w' || c == 'x' || c == 'z') {
                consonant_count++;
            }
        }

        // DGA indicators
        bool is_dga = entropy > 3.8 &&
                      has_numbers && has_letters &&
                      digit_count > 2 &&
                      consonant_count > 8 &&
                      domain.length() > 15;

        if (is_dga) {
            NetThreat threat;
            threat.type = NetThreatType::kDomainGeneration;
            threat.timestamp = GetTickCount64();
            threat.confidence = std::min(0.85, entropy / 5.0);
            threat.mitre_technique = "T1568.002";
            threat.description = "Possible DGA domain: " + domain;
            threat.evidence = "entropy=" + std::to_string(entropy) +
                             ", digits=" + std::to_string(digit_count) +
                             ", consonants=" + std::to_string(consonant_count);
            findings.push_back(threat);
        }
    }

    return findings;
}

NetMonitor::NetAnalysis NetMonitor::Analyze() const {
    std::lock_guard<std::mutex> lock(mutex_);

    NetAnalysis analysis;
    analysis.total_events = static_cast<uint32_t>(events_.size());
    analysis.total_connections = static_cast<uint32_t>(connections_.size());
    analysis.unique_remote_ips = static_cast<uint32_t>(unique_ips_.size());
    analysis.unique_domains = static_cast<uint32_t>(unique_domains_.size());

    uint32_t active = 0;
    uint64_t total_sent = 0, total_recv = 0;
    uint32_t dns = 0, http = 0, tls = 0;

    for (const auto& pair : connections_) {
        if (pair.second.is_active) active++;
        total_sent += pair.second.bytes_sent;
        total_recv += pair.second.bytes_recv;
    }

    for (const auto& e : events_) {
        if (e.type == NetEventType::kDNSSend) dns++;
        if (e.type == NetEventType::kHTTPRequest) http++;
        if (e.type == NetEventType::kTLSHandshake) tls++;
    }

    analysis.active_connections = active;
    analysis.total_bytes_sent = total_sent;
    analysis.total_bytes_recv = total_recv;
    analysis.dns_queries = dns;
    analysis.http_requests = http;
    analysis.tls_connections = tls;
    analysis.threat_count = 0; // Would call DetectThreats()
    analysis.has_suspicious_activity = false;

    return analysis;
}

void NetMonitor::Clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    events_.clear();
    connections_.clear();
    dns_query_count_.clear();
    unique_ips_.clear();
    unique_domains_.clear();
}

bool NetMonitor::IsPrivateIP(const std::string& addr) const {
    if (addr.empty()) return false;
    if (addr.substr(0, 4) == "10.") return true;
    if (addr.substr(0, 8) == "172.16." || addr.substr(0, 8) == "172.17." ||
        addr.substr(0, 8) == "172.18." || addr.substr(0, 8) == "172.19." ||
        addr.substr(0, 8) == "172.20." || addr.substr(0, 8) == "172.21." ||
        addr.substr(0, 8) == "172.22." || addr.substr(0, 8) == "172.23." ||
        addr.substr(0, 8) == "172.24." || addr.substr(0, 8) == "172.25." ||
        addr.substr(0, 8) == "172.26." || addr.substr(0, 8) == "172.27." ||
        addr.substr(0, 8) == "172.28." || addr.substr(0, 8) == "172.29." ||
        addr.substr(0, 8) == "172.30." || addr.substr(0, 8) == "172.31.") return true;
    if (addr.substr(0, 8) == "192.168.") return true;
    if (addr == "127.0.0.1") return true;
    return false;
}

bool NetMonitor::IsSuspiciousPort(uint16_t port) const {
    static const std::unordered_set<uint16_t> suspicious = {
        4444, 5555, 6666, 7777, 8888, 9999,
        1337, 31337, 12345, 54321, 65535,
        4443, 8443, 9443,
    };
    return suspicious.count(port) > 0;
}

bool NetMonitor::IsKnownBadIP(const std::string& addr) const {
    // Would load from threat intelligence database
    return false;
}

bool NetMonitor::IsKnownBadPort(uint16_t port) const {
    static const std::unordered_set<uint16_t> bad_ports = {
        4444, 5555, 6666, 7777, 8888, 9999,
        1337, 31337, 12345, 54321,
    };
    return bad_ports.count(port) > 0;
}

double NetMonitor::CalculateEntropy(const std::string& data) const {
    if (data.empty()) return 0.0;

    int freq[256] = {};
    for (unsigned char c : data) freq[c]++;

    double entropy = 0.0;
    double len = static_cast<double>(data.length());
    for (int i = 0; i < 256; i++) {
        if (freq[i] == 0) continue;
        double p = freq[i] / len;
        entropy -= p * log2(p);
    }

    return entropy;
}

std::string NetMonitor::ExtractDomain(const std::string& url) const {
    // Simple domain extraction
    std::string domain = url;

    // Remove protocol
    size_t proto_end = domain.find("://");
    if (proto_end != std::string::npos) {
        domain = domain.substr(proto_end + 3);
    }

    // Remove path
    size_t path_start = domain.find('/');
    if (path_start != std::string::npos) {
        domain = domain.substr(0, path_start);
    }

    // Remove port
    size_t port_start = domain.find(':');
    if (port_start != std::string::npos) {
        domain = domain.substr(0, port_start);
    }

    return domain;
}

} // namespace eagle
