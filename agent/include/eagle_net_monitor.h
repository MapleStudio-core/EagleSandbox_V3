// eagle_net_monitor.h - Network traffic monitoring for EagleSandbox agent
//
// Monitors network connections, DNS queries, HTTP requests, and detects
// suspicious network behavior including C2 communication, data exfiltration,
// tunneling, and lateral movement.
//
// SECURITY: This is a DEFENSIVE monitoring module.
#pragma once

#ifndef EAGLE_NET_MONITOR_H_
#define EAGLE_NET_MONITOR_H_

#include <Windows.h>
#include <WinSock2.h>
#include <cstdint>
#include <string>
#include <vector>
#include <mutex>
#include <unordered_map>
#include <unordered_set>
#include <functional>

#pragma comment(lib, "ws2_32.lib")

namespace eagle {

// ---------------------------------------------------------------------------
// Network event types
// ---------------------------------------------------------------------------

enum class NetEventType : uint32_t {
    kSocketCreate = 0,
    kSocketBind,
    kSocketConnect,
    kSocketListen,
    kSocketAccept,
    kSocketSend,
    kSocketRecv,
    kSocketClose,
    kDNSSend,
    kDNSRecv,
    kHTTPConnect,
    kHTTPRequest,
    kHTTPResponse,
    kTLSHandshake,
    kTLSCertificate,
    kICMPSend,
    kICMPRecv,
    kRawSocket,
    kProxyConnect,
    kFirewallChange,
    kNetworkConfigChange,
    kLast,
};

// Socket type
enum class SocketType : uint32_t {
    kTCP = 0,
    kUDP,
    kRaw,
    kICMP,
    kUnknown,
};

// Connection state
enum class ConnectionState : uint32_t {
    kClosed = 0,
    kListen,
    kSynSent,
    kSynReceived,
    kEstablished,
    kFinWait1,
    kFinWait2,
    kCloseWait,
    kClosing,
    kLastAck,
    kTimeWait,
};

// ---------------------------------------------------------------------------
// Network event records
// ---------------------------------------------------------------------------

struct NetEvent {
    NetEventType    type;
    uint64_t        timestamp;
    uint32_t        process_id;
    std::string     process_name;

    // Socket details
    uint64_t        socket_handle;
    SocketType      socket_type;
    ConnectionState state;

    // Address info
    std::string     local_addr;
    uint16_t        local_port;
    std::string     remote_addr;
    uint16_t        remote_port;

    // Data info
    uint64_t        bytes_sent;
    uint64_t        bytes_recv;
    std::string     data_preview;     // First 256 bytes of data
    std::string     protocol;         // HTTP, DNS, TLS, etc.

    // DNS specific
    std::string     dns_query;
    uint16_t        dns_type;         // A, AAAA, MX, etc.
    std::string     dns_response;

    // HTTP specific
    std::string     http_method;
    std::string     http_url;
    std::string     http_host;
    uint16_t        http_status;
    std::string     http_user_agent;

    // TLS specific
    std::string     tls_sni;
    std::string     tls_version;
    std::string     tls_cipher;
    std::string     tls_cert_subject;
    std::string     tls_cert_issuer;
    std::string     tls_cert_hash;

    // Extra
    std::string     extra;
    bool            success;

    NetEvent() : type(NetEventType::kSocketCreate), timestamp(0),
                 process_id(0), socket_handle(0),
                 socket_type(SocketType::kUnknown),
                 state(ConnectionState::kClosed),
                 local_port(0), remote_port(0),
                 bytes_sent(0), bytes_recv(0),
                 dns_type(0), http_status(0),
                 success(true) {}
};

// ---------------------------------------------------------------------------
// Connection tracking
// ---------------------------------------------------------------------------

struct ConnectionInfo {
    uint64_t        socket_handle;
    uint32_t        process_id;
    std::string     process_name;
    SocketType      type;
    ConnectionState state;
    std::string     local_addr;
    uint16_t        local_port;
    std::string     remote_addr;
    uint16_t        remote_port;
    uint64_t        bytes_sent;
    uint64_t        bytes_recv;
    uint64_t        create_time;
    uint64_t        last_activity;
    uint32_t        send_count;
    uint32_t        recv_count;
    bool            is_active;

    ConnectionInfo() : socket_handle(0), process_id(0),
                       type(SocketType::kUnknown),
                       state(ConnectionState::kClosed),
                       local_port(0), remote_port(0),
                       bytes_sent(0), bytes_recv(0),
                       create_time(0), last_activity(0),
                       send_count(0), recv_count(0),
                       is_active(true) {}
};

// ---------------------------------------------------------------------------
// Suspicious network findings
// ---------------------------------------------------------------------------

enum class NetThreatType : uint32_t {
    kNone = 0,
    kC2Communication,         // Command and control beacon
    kDataExfiltration,        // Large outbound data transfer
    kDNSTunneling,            // DNS-based data exfiltration
    kHTTPSTunneling,          // HTTPS-based tunneling
    kICMPTunneling,           // ICMP-based data exfiltration
    kPortScanning,            // Network reconnaissance
    kLateralMovement,         // Internal network movement
    kReverseShell,            // Reverse shell connection
    kDNSExfil,                // DNS query-based exfiltration
    kCryptomining,            // Cryptocurrency mining pool
    kTorConnection,           // Tor network connection
    kSuspiciousPort,          // Connection to known-bad port
    kSuspiciousIP,            // Connection to known-bad IP
    kDomainGeneration,        // DGA domain communication
    kFastFlux,                // Fast-flux DNS
    kProtocolAnomaly,         // Protocol-level anomaly
    kEncodedPayload,          // Base64/hex encoded payload in network
    kSuspiciousUserAgent,     // Suspicious HTTP User-Agent
    kSelfSignedCert,          // Self-signed TLS certificate
    kHighEntropyDNS,          // High entropy DNS labels
    kLast,
};

struct NetThreat {
    NetThreatType   type;
    uint32_t        process_id;
    std::string     process_name;
    uint64_t        timestamp;
    double          confidence;     // 0.0 - 1.0
    std::string     description;
    std::string     evidence;
    std::string     remote_addr;
    uint16_t        remote_port;
    std::string     mitre_technique;
};

// ---------------------------------------------------------------------------
// NetMonitor class
// ---------------------------------------------------------------------------

class NetMonitor {
public:
    NetMonitor();
    ~NetMonitor();

    bool Initialize();

    // Record network events
    void RecordSocketCreate(uint32_t pid, uint64_t handle,
                            SocketType type);
    void RecordSocketConnect(uint32_t pid, uint64_t handle,
                             const char* remote_addr, uint16_t remote_port,
                             bool success);
    void RecordSocketBind(uint32_t pid, uint64_t handle,
                          const char* local_addr, uint16_t local_port);
    void RecordSocketSend(uint32_t pid, uint64_t handle,
                          const uint8_t* data, uint32_t size);
    void RecordSocketRecv(uint32_t pid, uint64_t handle,
                          const uint8_t* data, uint32_t size);
    void RecordSocketClose(uint32_t pid, uint64_t handle);

    void RecordDNSQuery(uint32_t pid, const char* query, uint16_t type);
    void RecordDNSResponse(uint32_t pid, const char* query,
                           const char* response);

    void RecordHTTPConnect(uint32_t pid, const char* host, uint16_t port,
                           bool use_tls);
    void RecordHTTPRequest(uint32_t pid, const char* method,
                           const char* url, const char* host,
                           const char* user_agent);
    void RecordHTTPResponse(uint32_t pid, uint16_t status,
                            const uint8_t* body, uint32_t body_size);

    void RecordTLSHandshake(uint32_t pid, const char* sni,
                            const char* version, const char* cipher);
    void RecordTLSCertificate(uint32_t pid, const char* subject,
                              const char* issuer, const char* hash);

    // Get events
    std::vector<NetEvent> GetEvents() const;
    std::vector<ConnectionInfo> GetConnections() const;
    std::vector<ConnectionInfo> GetActiveConnections() const;

    // Threat detection
    std::vector<NetThreat> DetectThreats() const;
    std::vector<NetThreat> DetectC2Beacons() const;
    std::vector<NetThreat> DetectDataExfiltration() const;
    std::vector<NetThreat> DetectDNSTunneling() const;
    std::vector<NetThreat> DetectPortScanning() const;
    std::vector<NetThreat> DetectReverseShells() const;
    std::vector<NetThreat> DetectCryptomining() const;
    std::vector<NetThreat> DetectTorConnections() const;
    std::vector<NetThreat> DetectDGADomains() const;

    // Analysis
    struct NetAnalysis {
        uint32_t total_events;
        uint32_t total_connections;
        uint32_t active_connections;
        uint32_t dns_queries;
        uint32_t http_requests;
        uint32_t tls_connections;
        uint64_t total_bytes_sent;
        uint64_t total_bytes_recv;
        uint32_t unique_remote_ips;
        uint32_t unique_domains;
        uint32_t threat_count;
        bool     has_suspicious_activity;
        std::vector<std::string> findings;
    };
    NetAnalysis Analyze() const;

    void Clear();

private:
    mutable std::mutex mutex_;
    std::vector<NetEvent> events_;
    std::unordered_map<uint64_t, ConnectionInfo> connections_;
    std::unordered_map<std::string, uint32_t> dns_query_count_;
    std::unordered_set<std::string> unique_ips_;
    std::unordered_set<std::string> unique_domains_;
    bool initialized_;

    void AddEvent(const NetEvent& event);
    bool IsPrivateIP(const std::string& addr) const;
    bool IsSuspiciousPort(uint16_t port) const;
    bool IsKnownBadIP(const std::string& addr) const;
    bool IsKnownBadPort(uint16_t port) const;
    double CalculateEntropy(const std::string& data) const;
    std::string ExtractDomain(const std::string& url) const;
};

} // namespace eagle

#endif // EAGLE_NET_MONITOR_H_
