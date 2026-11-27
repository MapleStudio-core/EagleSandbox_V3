// eagle_crypto_monitor.cpp - Cryptographic API monitoring implementation
//
// Monitors all cryptographic operations and detects suspicious patterns
// including ransomware encryption, crypto mining, and certificate abuse.
//
// SECURITY: This is a DEFENSIVE monitoring module.

#include "eagle_crypto_monitor.h"
#include "eagle_common.h"
#include <algorithm>
#include <cmath>
#include <cstring>

namespace eagle {

// ===========================================================================
// CryptoMonitor implementation
// ===========================================================================

CryptoMonitor::CryptoMonitor() : initialized_(false) {}

CryptoMonitor::~CryptoMonitor() {
    Clear();
}

bool CryptoMonitor::Initialize() {
    initialized_ = true;
    events_.reserve(1024);
    return true;
}

void CryptoMonitor::AddEvent(const CryptoEvent& event) {
    std::lock_guard<std::mutex> lock(mutex_);
    events_.push_back(event);
}

void CryptoMonitor::RecordKeyGenerate(HCRYPTPROV provider, ALG_ID alg_id,
                                       HCRYPTKEY key, uint32_t key_size,
                                       bool success) {
    CryptoEvent event;
    event.type = CryptoEventType::kKeyGenerate;
    event.timestamp = GetTickCount64();
    event.process_id = GetCurrentProcessId();
    event.api_name = "CryptGenKey";
    event.algorithm = AlgorithmName(alg_id);
    event.algo_class = ClassifyAlgorithm(alg_id);
    event.key_size = key_size;
    event.key_handle = reinterpret_cast<uint64_t>(key);
    event.success = success;

    AddEvent(event);

    if (success && key) {
        std::lock_guard<std::mutex> lock(mutex_);
        CryptoKeyInfo info;
        info.handle = reinterpret_cast<uint64_t>(key);
        info.algorithm = event.algorithm;
        info.algo_class = event.algo_class;
        info.key_size = key_size;
        info.exportable = false;
        info.is_session_key = true;
        info.creation_time = event.timestamp;
        info.encrypt_count = 0;
        info.decrypt_count = 0;
        info.export_count = 0;
        key_map_[info.handle] = info;
    }
}

void CryptoMonitor::RecordKeyImport(HCRYPTPROV provider, ALG_ID alg_id,
                                     uint32_t data_size, bool success) {
    CryptoEvent event;
    event.type = CryptoEventType::kKeyImport;
    event.timestamp = GetTickCount64();
    event.process_id = GetCurrentProcessId();
    event.api_name = "CryptImportKey";
    event.algorithm = AlgorithmName(alg_id);
    event.algo_class = ClassifyAlgorithm(alg_id);
    event.data_size = data_size;
    event.success = success;

    AddEvent(event);
}

void CryptoMonitor::RecordKeyExport(HCRYPTKEY key, uint32_t blob_type,
                                     uint32_t data_size, bool success) {
    CryptoEvent event;
    event.type = CryptoEventType::kKeyExport;
    event.timestamp = GetTickCount64();
    event.process_id = GetCurrentProcessId();
    event.api_name = "CryptExportKey";
    event.key_handle = reinterpret_cast<uint64_t>(key);
    event.data_size = data_size;
    event.flags = blob_type;
    event.success = success;

    AddEvent(event);

    if (success) {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = key_map_.find(event.key_handle);
        if (it != key_map_.end()) {
            it->second.export_count++;
        }
    }
}

void CryptoMonitor::RecordKeyDerive(HCRYPTKEY base_key, ALG_ID alg_id,
                                     HCRYPTKEY derived_key, bool success) {
    CryptoEvent event;
    event.type = CryptoEventType::kKeyDerive;
    event.timestamp = GetTickCount64();
    event.process_id = GetCurrentProcessId();
    event.api_name = "CryptDeriveKey";
    event.algorithm = AlgorithmName(alg_id);
    event.algo_class = ClassifyAlgorithm(alg_id);
    event.key_handle = reinterpret_cast<uint64_t>(derived_key);
    event.extra = "base_key=" + std::to_string(reinterpret_cast<uint64_t>(base_key));
    event.success = success;

    AddEvent(event);
}

void CryptoMonitor::RecordEncrypt(HCRYPTKEY key, HCRYPTHASH hash,
                                   bool final, uint32_t data_size,
                                   bool success) {
    CryptoEvent event;
    event.type = CryptoEventType::kEncrypt;
    event.timestamp = GetTickCount64();
    event.process_id = GetCurrentProcessId();
    event.api_name = "CryptEncrypt";
    event.key_handle = reinterpret_cast<uint64_t>(key);
    event.data_size = data_size;
    event.flags = final ? 1 : 0;
    event.success = success;

    AddEvent(event);

    if (success) {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = key_map_.find(event.key_handle);
        if (it != key_map_.end()) {
            it->second.encrypt_count++;
        }
    }
}

void CryptoMonitor::RecordDecrypt(HCRYPTKEY key, HCRYPTHASH hash,
                                   bool final, uint32_t data_size,
                                   bool success) {
    CryptoEvent event;
    event.type = CryptoEventType::kDecrypt;
    event.timestamp = GetTickCount64();
    event.process_id = GetCurrentProcessId();
    event.api_name = "CryptDecrypt";
    event.key_handle = reinterpret_cast<uint64_t>(key);
    event.data_size = data_size;
    event.flags = final ? 1 : 0;
    event.success = success;

    AddEvent(event);

    if (success) {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = key_map_.find(event.key_handle);
        if (it != key_map_.end()) {
            it->second.decrypt_count++;
        }
    }
}

void CryptoMonitor::RecordHash(HCRYPTHASH hash, ALG_ID alg_id,
                                uint32_t data_size, bool success) {
    CryptoEvent event;
    event.type = CryptoEventType::kHash;
    event.timestamp = GetTickCount64();
    event.process_id = GetCurrentProcessId();
    event.api_name = "CryptHashData";
    event.algorithm = AlgorithmName(alg_id);
    event.algo_class = CryptoAlgoClass::kHash;
    event.data_size = data_size;
    event.success = success;

    AddEvent(event);
}

void CryptoMonitor::RecordCertEnum(uint32_t store_flags,
                                    const char* store_name,
                                    uint32_t cert_count) {
    CryptoEvent event;
    event.type = CryptoEventType::kCertEnum;
    event.timestamp = GetTickCount64();
    event.process_id = GetCurrentProcessId();
    event.api_name = "CertEnumCertificatesInStore";
    event.extra = std::string("store=") + (store_name ? store_name : "unknown");
    event.data_size = cert_count;
    event.flags = store_flags;
    event.success = true;

    AddEvent(event);
}

void CryptoMonitor::RecordCertInstall(const char* store_name,
                                       const char* subject,
                                       bool success) {
    CryptoEvent event;
    event.type = CryptoEventType::kCertInstall;
    event.timestamp = GetTickCount64();
    event.process_id = GetCurrentProcessId();
    event.api_name = "CertAddCertificateContextToStore";
    event.extra = std::string("store=") + (store_name ? store_name : "") +
                  " subject=" + (subject ? subject : "");
    event.success = success;

    AddEvent(event);
}

void CryptoMonitor::RecordRandomGenerate(uint32_t size, bool success) {
    CryptoEvent event;
    event.type = CryptoEventType::kRandomGenerate;
    event.timestamp = GetTickCount64();
    event.process_id = GetCurrentProcessId();
    event.api_name = "CryptGenRandom";
    event.data_size = size;
    event.success = success;

    AddEvent(event);
}

void CryptoMonitor::RecordBCryptGenKey(const wchar_t* algorithm,
                                        uint32_t key_size,
                                        uint64_t handle, bool success) {
    CryptoEvent event;
    event.type = CryptoEventType::kBCryptGenKey;
    event.timestamp = GetTickCount64();
    event.process_id = GetCurrentProcessId();
    event.api_name = "BCryptGenerateKeyPair";
    event.algorithm = BCryptAlgorithmName(algorithm);
    event.key_size = key_size;
    event.key_handle = handle;
    event.success = success;

    AddEvent(event);
}

void CryptoMonitor::RecordBCryptEncrypt(uint64_t key_handle,
                                         uint32_t data_size,
                                         bool success) {
    CryptoEvent event;
    event.type = CryptoEventType::kBCryptEncrypt;
    event.timestamp = GetTickCount64();
    event.process_id = GetCurrentProcessId();
    event.api_name = "BCryptEncrypt";
    event.key_handle = key_handle;
    event.data_size = data_size;
    event.success = success;

    AddEvent(event);
}

void CryptoMonitor::RecordBCryptDecrypt(uint64_t key_handle,
                                         uint32_t data_size,
                                         bool success) {
    CryptoEvent event;
    event.type = CryptoEventType::kBCryptDecrypt;
    event.timestamp = GetTickCount64();
    event.process_id = GetCurrentProcessId();
    event.api_name = "BCryptDecrypt";
    event.key_handle = key_handle;
    event.data_size = data_size;
    event.success = success;

    AddEvent(event);
}

std::vector<CryptoEvent> CryptoMonitor::GetEvents() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return events_;
}

std::vector<CryptoEvent> CryptoMonitor::GetEventsByType(
    CryptoEventType type) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<CryptoEvent> result;
    for (const auto& e : events_) {
        if (e.type == type) {
            result.push_back(e);
        }
    }
    return result;
}

CryptoMonitor::CryptoAnalysis CryptoMonitor::Analyze() const {
    std::lock_guard<std::mutex> lock(mutex_);

    CryptoAnalysis analysis;
    analysis.total_events = static_cast<uint32_t>(events_.size());
    analysis.unique_keys = static_cast<uint32_t>(key_map_.size());

    // Count operations
    for (const auto& e : events_) {
        switch (e.type) {
            case CryptoEventType::kEncrypt:
            case CryptoEventType::kBCryptEncrypt:
                analysis.encrypt_ops++;
                break;
            case CryptoEventType::kDecrypt:
            case CryptoEventType::kBCryptDecrypt:
                analysis.decrypt_ops++;
                break;
            case CryptoEventType::kHash:
                analysis.hash_ops++;
                break;
            case CryptoEventType::kKeyExport:
                analysis.key_exports++;
                break;
            case CryptoEventType::kCertEnum:
            case CryptoEventType::kCertInstall:
            case CryptoEventType::kCertExport:
            case CryptoEventType::kCertDelete:
                analysis.cert_ops++;
                break;
            default:
                break;
        }

        // Collect algorithms
        if (!e.algorithm.empty()) {
            bool found = false;
            for (const auto& a : analysis.algorithms_used) {
                if (a == e.algorithm) { found = true; break; }
            }
            if (!found) {
                analysis.algorithms_used.push_back(e.algorithm);
            }
        }

        // Check for weak algorithms
        if (IsWeakAlgorithm(e.algorithm)) {
            analysis.has_weak_algorithms = true;
        }
    }

    // Check for suspicious patterns
    // Ransomware-like: many encryptions, no decryptions
    if (analysis.encrypt_ops > 20 && analysis.decrypt_ops == 0) {
        analysis.ransomware_like = true;
        analysis.suspicious_findings.push_back(
            "Encrypt-only pattern: " + std::to_string(analysis.encrypt_ops) +
            " encryptions with 0 decryptions");
    }

    // Mining-like: many hash operations with specific algorithms
    if (analysis.hash_ops > 100) {
        for (const auto& algo : analysis.algorithms_used) {
            if (algo == "SHA-256" || algo == "CryptoNight" || algo == "RandomX") {
                analysis.mining_like = true;
                analysis.suspicious_findings.push_back(
                    "High hash operation count with " + algo);
                break;
            }
        }
    }

    // Key export without import (imported from raw bytes)
    if (analysis.key_exports > 0) {
        bool has_import = false;
        for (const auto& e : events_) {
            if (e.type == CryptoEventType::kKeyImport) {
                has_import = true;
                break;
            }
        }
        if (!has_import && analysis.key_exports > 0) {
            analysis.suspicious_findings.push_back(
                "Keys exported without prior import");
        }
    }

    analysis.has_suspicious_patterns = !analysis.suspicious_findings.empty();

    return analysis;
}

bool CryptoMonitor::IsRansomwareLike() const {
    auto analysis = Analyze();
    return analysis.ransomware_like;
}

bool CryptoMonitor::IsMiningLike() const {
    auto analysis = Analyze();
    return analysis.mining_like;
}

void CryptoMonitor::Clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    events_.clear();
    key_map_.clear();
    provider_map_.clear();
}

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

std::string CryptoMonitor::AlgorithmName(ALG_ID alg_id) const {
    return crypto_util::AlgIdToName(alg_id);
}

CryptoAlgoClass CryptoMonitor::ClassifyAlgorithm(ALG_ID alg_id) const {
    switch (alg_id) {
        case CALG_AES:
        case CALG_AES_128:
        case CALG_AES_192:
        case CALG_AES_256:
        case CALG_DES:
        case CALG_3DES:
        case CALG_3DES_112:
        case CALG_RC2:
            return CryptoAlgoClass::kSymmetricBlock;

        case CALG_RC4:
            return CryptoAlgoClass::kSymmetricStream;

        case CALG_RSA_KEYX:
        case CALG_RSA_SIGN:
        case CALG_DSS_SIGN:
        case CALG_DH_EPHEM:
            return CryptoAlgoClass::kAsymmetric;

        case CALG_MD5:
        case CALG_SHA1:
        case CALG_SHA_256:
        case CALG_SHA_384:
        case CALG_SHA_512:
            return CryptoAlgoClass::kHash;

        default:
            return CryptoAlgoClass::kUnknown;
    }
}

std::string CryptoMonitor::BCryptAlgorithmName(const wchar_t* alg) const {
    if (!alg) return "unknown";

    if (wcscmp(alg, BCRYPT_AES_ALGORITHM) == 0) return "AES";
    if (wcscmp(alg, BCRYPT_DES_ALGORITHM) == 0) return "DES";
    if (wcscmp(alg, BCRYPT_3DES_ALGORITHM) == 0) return "3DES";
    if (wcscmp(alg, BCRYPT_RC4_ALGORITHM) == 0) return "RC4";
    if (wcscmp(alg, BCRYPT_RSA_ALGORITHM) == 0) return "RSA";
    if (wcscmp(alg, BCRYPT_MD5_ALGORITHM) == 0) return "MD5";
    if (wcscmp(alg, BCRYPT_SHA1_ALGORITHM) == 0) return "SHA-1";
    if (wcscmp(alg, BCRYPT_SHA256_ALGORITHM) == 0) return "SHA-256";
    if (wcscmp(alg, BCRYPT_SHA384_ALGORITHM) == 0) return "SHA-384";
    if (wcscmp(alg, BCRYPT_SHA512_ALGORITHM) == 0) return "SHA-512";
    if (wcscmp(alg, BCRYPT_DH_ALGORITHM) == 0) return "DH";
    if (wcscmp(alg, BCRYPT_ECDSA_ALGORITHM) == 0) return "ECDSA";
    if (wcscmp(alg, BCRYPT_ECDH_P256_ALGORITHM) == 0) return "ECDH-P256";

    // Convert wchar to string
    char buf[256] = {};
    WideCharToMultiByte(CP_UTF8, 0, alg, -1, buf, sizeof(buf), nullptr, nullptr);
    return std::string(buf);
}

bool CryptoMonitor::IsWeakAlgorithm(const std::string& algo) const {
    static const char* weak[] = {
        "DES", "RC2", "RC4", "MD5", "SHA-1", "MD4", "MD2", nullptr
    };
    for (int i = 0; weak[i]; i++) {
        if (algo == weak[i]) return true;
    }
    return false;
}

// ===========================================================================
// crypto_util namespace implementation
// ===========================================================================

namespace crypto_util {

const char* AlgIdToName(ALG_ID alg_id) {
    switch (alg_id) {
        case CALG_AES:        return "AES";
        case CALG_AES_128:    return "AES-128";
        case CALG_AES_192:    return "AES-192";
        case CALG_AES_256:    return "AES-256";
        case CALG_DES:        return "DES";
        case CALG_3DES:       return "3DES";
        case CALG_3DES_112:   return "3DES-112";
        case CALG_RC2:        return "RC2";
        case CALG_RC4:        return "RC4";
        case CALG_RSA_KEYX:   return "RSA-KEYX";
        case CALG_RSA_SIGN:   return "RSA-SIGN";
        case CALG_DSS_SIGN:   return "DSS";
        case CALG_DH_EPHEM:   return "DH";
        case CALG_MD5:        return "MD5";
        case CALG_SHA1:       return "SHA-1";
        case CALG_SHA_256:    return "SHA-256";
        case CALG_SHA_384:    return "SHA-384";
        case CALG_SHA_512:    return "SHA-512";
        case CALG_MAC:        return "MAC";
        default:              return "UNKNOWN";
    }
}

ALG_ID NameToAlgId(const char* name) {
    if (!name) return 0;
    if (strcmp(name, "AES") == 0) return CALG_AES;
    if (strcmp(name, "DES") == 0) return CALG_DES;
    if (strcmp(name, "3DES") == 0) return CALG_3DES;
    if (strcmp(name, "RC2") == 0) return CALG_RC2;
    if (strcmp(name, "RC4") == 0) return CALG_RC4;
    if (strcmp(name, "MD5") == 0) return CALG_MD5;
    if (strcmp(name, "SHA-1") == 0) return CALG_SHA1;
    if (strcmp(name, "SHA-256") == 0) return CALG_SHA_256;
    return 0;
}

bool IsWeakAlgorithm(ALG_ID alg_id) {
    switch (alg_id) {
        case CALG_DES:
        case CALG_RC2:
        case CALG_RC4:
        case CALG_MD5:
        case CALG_SHA1:
            return true;
        default:
            return false;
    }
}

bool IsWeakBCryptAlgorithm(const wchar_t* algorithm) {
    if (!algorithm) return false;
    if (wcscmp(algorithm, BCRYPT_DES_ALGORITHM) == 0) return true;
    if (wcscmp(algorithm, BCRYPT_RC4_ALGORITHM) == 0) return true;
    if (wcscmp(algorithm, BCRYPT_MD5_ALGORITHM) == 0) return true;
    if (wcscmp(algorithm, BCRYPT_SHA1_ALGORITHM) == 0) return true;
    return false;
}

uint32_t RecommendedKeySize(ALG_ID alg_id) {
    switch (alg_id) {
        case CALG_AES:        return 256;
        case CALG_AES_128:    return 128;
        case CALG_AES_192:    return 192;
        case CALG_AES_256:    return 256;
        case CALG_DES:        return 56;
        case CALG_3DES:       return 168;
        case CALG_RC2:        return 128;
        case CALG_RC4:        return 128;
        case CALG_RSA_KEYX:   return 2048;
        case CALG_RSA_SIGN:   return 2048;
        default:              return 128;
    }
}

bool IsInsecureKeySize(ALG_ID alg_id, uint32_t key_size) {
    uint32_t recommended = RecommendedKeySize(alg_id);
    return (key_size < recommended);
}

double CalculateEntropy(const uint8_t* data, size_t size) {
    if (!data || size == 0) return 0.0;

    uint32_t freq[256] = {};
    for (size_t i = 0; i < size; i++) {
        freq[data[i]]++;
    }

    double entropy = 0.0;
    double len = static_cast<double>(size);
    for (int i = 0; i < 256; i++) {
        if (freq[i] > 0) {
            double p = static_cast<double>(freq[i]) / len;
            entropy -= p * log2(p);
        }
    }

    return entropy;
}

bool LooksEncrypted(const uint8_t* data, size_t size, double threshold) {
    if (size < 256) return false; // Need enough data for meaningful entropy

    // Sample multiple regions
    size_t sample_size = std::min(size, static_cast<size_t>(4096));
    size_t step = sample_size / 4;

    int high_entropy_regions = 0;
    for (size_t offset = 0; offset + 1024 <= sample_size; offset += step) {
        double e = CalculateEntropy(data + offset, 1024);
        if (e > threshold) {
            high_entropy_regions++;
        }
    }

    // If most regions have high entropy, data is likely encrypted
    return (high_entropy_regions >= 3);
}

// Known crypto constants
static const uint8_t kAES_SBox[] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
    0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
};

static const uint8_t kSHA256_Init[] = {
    0x6a, 0x09, 0xe6, 0x67, 0xbb, 0x67, 0xae, 0x85,
    0x3c, 0x6e, 0xf3, 0x72, 0xa5, 0x4f, 0xf5, 0x3a,
};

static const uint8_t kMD5_Init[] = {
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
};

static const uint8_t kSHA1_Init[] = {
    0x67, 0x45, 0x23, 0x01, 0xef, 0xcd, 0xab, 0x89,
    0x98, 0xba, 0xdc, 0xfe, 0x10, 0x32, 0x54, 0x76,
};

static const CryptoConstant kKnownConstants[] = {
    {"AES_SBox", kAES_SBox, sizeof(kAES_SBox)},
    {"SHA256_Init", kSHA256_Init, sizeof(kSHA256_Init)},
    {"MD5_Init", kMD5_Init, sizeof(kMD5_Init)},
    {"SHA1_Init", kSHA1_Init, sizeof(kSHA1_Init)},
};

const CryptoConstant* GetKnownConstants(size_t* count) {
    if (count) *count = sizeof(kKnownConstants) / sizeof(kKnownConstants[0]);
    return kKnownConstants;
}

bool ContainsCryptoConstants(const uint8_t* data, size_t size) {
    if (!data || size < 16) return false;

    size_t const_count = 0;
    const CryptoConstant* constants = GetKnownConstants(&const_count);

    for (size_t i = 0; i < const_count; i++) {
        const uint8_t* pattern = constants[i].bytes;
        size_t pattern_size = constants[i].size;

        if (pattern_size > size) continue;

        // Search for the pattern in data
        for (size_t j = 0; j <= size - pattern_size; j++) {
            if (memcmp(data + j, pattern, pattern_size) == 0) {
                return true;
            }
        }
    }

    return false;
}

} // namespace crypto_util

} // namespace eagle
