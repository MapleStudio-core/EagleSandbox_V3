// eagle_crypto_monitor.h - Cryptographic API monitoring for EagleSandbox agent
//
// Monitors all cryptographic operations performed by the target process,
// including key generation, encryption/decryption, hashing, and certificate
// operations. Reports suspicious patterns to the control plane.
//
// SECURITY: This is a DEFENSIVE monitoring module.
#pragma once

#ifndef EAGLE_CRYPTO_MONITOR_H_
#define EAGLE_CRYPTO_MONITOR_H_

#include <Windows.h>
#include <Wincrypt.h>
#include <cstdint>
#include <string>
#include <vector>
#include <mutex>
#include <unordered_map>

namespace eagle {

// ---------------------------------------------------------------------------
// Crypto event types
// ---------------------------------------------------------------------------

enum class CryptoEventType : uint32_t {
    kKeyGenerate = 0,
    kKeyImport,
    kKeyExport,
    kKeyDerive,
    kKeyDuplicate,
    kKeyDestroy,
    kEncrypt,
    kDecrypt,
    kHash,
    kSign,
    kVerify,
    kCertEnum,
    kCertInstall,
    kCertExport,
    kCertDelete,
    kRandomGenerate,
    kBCryptOpen,
    kBCryptGenKey,
    kBCryptEncrypt,
    kBCryptDecrypt,
    kBCryptHash,
    kLast,
};

// Algorithm classification
enum class CryptoAlgoClass : uint32_t {
    kUnknown = 0,
    kSymmetricBlock,  // AES, DES, 3DES, RC4, etc.
    kSymmetricStream, // RC4, Salsa20, ChaCha20, etc.
    kAsymmetric,      // RSA, DSA, ECDSA, etc.
    kHash,            // MD5, SHA-1, SHA-256, etc.
    kKeyExchange,     // DH, ECDH, etc.
    kKDF,             // PBKDF2, HKDF, etc.
};

// Crypto event record
struct CryptoEvent {
    CryptoEventType type;
    uint64_t        timestamp;
    uint32_t        process_id;
    std::string     api_name;
    std::string     algorithm;
    CryptoAlgoClass algo_class;
    uint32_t        key_size;        // bits
    std::string     mode;            // CBC, ECB, GCM, CTR, etc.
    uint64_t        key_handle;      // opaque handle
    uint64_t        data_size;       // bytes encrypted/decrypted/hashed
    uint32_t        flags;
    bool            success;
    std::string     extra;           // additional context
};

// ---------------------------------------------------------------------------
// Crypto context tracking
// ---------------------------------------------------------------------------

struct CryptoKeyInfo {
    uint64_t        handle;
    std::string     algorithm;
    CryptoAlgoClass algo_class;
    uint32_t        key_size;
    bool            exportable;
    bool            is_session_key;
    uint64_t        creation_time;
    uint32_t        encrypt_count;   // times used for encryption
    uint32_t        decrypt_count;   // times used for decryption
    uint32_t        export_count;    // times exported
};

struct CryptoProviderInfo {
    HCRYPTPROV      handle;
    std::string     provider_name;
    uint32_t        provider_type;
    uint32_t        key_count;
    uint32_t        hash_count;
    uint64_t        creation_time;
};

// ---------------------------------------------------------------------------
// CryptoMonitor class
// ---------------------------------------------------------------------------

class CryptoMonitor {
public:
    CryptoMonitor();
    ~CryptoMonitor();

    // Initialize the crypto monitor
    bool Initialize();

    // Record crypto events (called from hooks)
    void RecordKeyGenerate(HCRYPTPROV provider, ALG_ID alg_id,
                           HCRYPTKEY key, uint32_t key_size, bool success);
    void RecordKeyImport(HCRYPTPROV provider, ALG_ID alg_id,
                         uint32_t data_size, bool success);
    void RecordKeyExport(HCRYPTKEY key, uint32_t blob_type,
                         uint32_t data_size, bool success);
    void RecordKeyDerive(HCRYPTKEY base_key, ALG_ID alg_id,
                         HCRYPTKEY derived_key, bool success);
    void RecordEncrypt(HCRYPTKEY key, HCRYPTHASH hash,
                       bool final, uint32_t data_size, bool success);
    void RecordDecrypt(HCRYPTKEY key, HCRYPTHASH hash,
                       bool final, uint32_t data_size, bool success);
    void RecordHash(HCRYPTHASH hash, ALG_ID alg_id,
                    uint32_t data_size, bool success);
    void RecordCertEnum(uint32_t store_flags, const char* store_name,
                        uint32_t cert_count);
    void RecordCertInstall(const char* store_name, const char* subject,
                           bool success);
    void RecordRandomGenerate(uint32_t size, bool success);

    // BCrypt API monitoring
    void RecordBCryptGenKey(const wchar_t* algorithm, uint32_t key_size,
                            uint64_t handle, bool success);
    void RecordBCryptEncrypt(uint64_t key_handle, uint32_t data_size,
                             bool success);
    void RecordBCryptDecrypt(uint64_t key_handle, uint32_t data_size,
                             bool success);

    // Get all recorded events
    std::vector<CryptoEvent> GetEvents() const;
    std::vector<CryptoEvent> GetEventsByType(CryptoEventType type) const;

    // Analysis
    struct CryptoAnalysis {
        uint32_t total_events;
        uint32_t unique_keys;
        uint32_t encrypt_ops;
        uint32_t decrypt_ops;
        uint32_t hash_ops;
        uint32_t key_exports;
        uint32_t cert_ops;
        bool     has_weak_algorithms;
        bool     has_suspicious_patterns;
        bool     ransomware_like;    // encrypt-only, many files
        bool     mining_like;        // specific hash patterns
        std::vector<std::string> algorithms_used;
        std::vector<std::string> suspicious_findings;
    };

    CryptoAnalysis Analyze() const;

    // Check for ransomware-like behavior
    bool IsRansomwareLike() const;

    // Check for crypto mining behavior
    bool IsMiningLike() const;

    // Get key usage summary
    std::unordered_map<uint64_t, CryptoKeyInfo> GetKeyMap() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return key_map_;
    }

    // Clear all events
    void Clear();

private:
    mutable std::mutex mutex_;
    std::vector<CryptoEvent> events_;
    std::unordered_map<uint64_t, CryptoKeyInfo> key_map_;
    std::unordered_map<uintptr_t, CryptoProviderInfo> provider_map_;
    bool initialized_;

    // Helper functions
    std::string AlgorithmName(ALG_ID alg_id) const;
    CryptoAlgoClass ClassifyAlgorithm(ALG_ID alg_id) const;
    std::string BCryptAlgorithmName(const wchar_t* alg) const;
    bool IsWeakAlgorithm(const std::string& algo) const;
    void AddEvent(const CryptoEvent& event);
};

// ---------------------------------------------------------------------------
// Utility functions
// ---------------------------------------------------------------------------

namespace crypto_util {

// Convert ALG_ID to human-readable name
const char* AlgIdToName(ALG_ID alg_id);

// Convert algorithm name to ALG_ID
ALG_ID NameToAlgId(const char* name);

// Check if an algorithm is considered weak/deprecated
bool IsWeakAlgorithm(ALG_ID alg_id);
bool IsWeakBCryptAlgorithm(const wchar_t* algorithm);

// Get recommended minimum key size for an algorithm
uint32_t RecommendedKeySize(ALG_ID alg_id);

// Check if a key size is considered insecure
bool IsInsecureKeySize(ALG_ID alg_id, uint32_t key_size);

// Calculate entropy of data (for detecting encrypted content)
double CalculateEntropy(const uint8_t* data, size_t size);

// Check if data looks encrypted (high entropy)
bool LooksEncrypted(const uint8_t* data, size_t size, double threshold = 7.0);

// Detect common crypto constants in memory
bool ContainsCryptoConstants(const uint8_t* data, size_t size);

// Known crypto constants (AES S-box, SHA-256 init values, etc.)
struct CryptoConstant {
    const char* name;
    const uint8_t* bytes;
    size_t size;
};

const CryptoConstant* GetKnownConstants(size_t* count);

} // namespace crypto_util

} // namespace eagle

#endif // EAGLE_CRYPTO_MONITOR_H_
