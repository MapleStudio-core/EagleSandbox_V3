// Package cryptodetect analyzes cryptographic behavior of sandbox samples.
//
// It detects ransomware encryption patterns, crypto mining, certificate
// manipulation, key derivation, and other cryptographic behaviors that
// indicate malicious intent.
//
// SECURITY: This module is for DEFENSIVE analysis only.
package cryptodetect

import (
	"encoding/binary"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// File entropy analysis (ransomware detection)
// ---------------------------------------------------------------------------

// EntropyEvent represents a file entropy measurement event.
type EntropyEvent struct {
	FilePath  string
	Offset    int64
	Size      int64
	Entropy   float64 // Shannon entropy (0-8 for bytes)
	Timestamp time.Time
	ProcessID uint32
}

// RansomwareFinding represents a detected ransomware encryption pattern.
type RansomwareFinding struct {
	ProcessID     uint32
	ProcessName   string
	FilesAffected int
	AvgEntropy    float64
	MaxEntropy    float64
	Extensions    []string // file extensions targeted
	Patterns      []string // detected encryption patterns
	Technique     string
	Confidence    float64
	Description   string
}

// DetectRansomware analyzes file entropy patterns for ransomware behavior.
func DetectRansomware(events []EntropyEvent) []RansomwareFinding {
	// Group by process
	byProc := make(map[uint32][]EntropyEvent)
	for _, e := range events {
		byProc[e.ProcessID] = append(byProc[e.ProcessID], e)
	}

	var findings []RansomwareFinding

	for pid, procEvents := range byProc {
		if len(procEvents) < 5 {
			continue // need multiple files to detect pattern
		}

		var totalEntropy float64
		maxEntropy := 0.0
		extSet := make(map[string]int)
		highEntropyCount := 0

		for _, e := range procEvents {
			totalEntropy += e.Entropy
			if e.Entropy > maxEntropy {
				maxEntropy = e.Entropy
			}
			if e.Entropy > 7.0 { // high entropy = likely encrypted
				highEntropyCount++
			}

			// Extract extension
			ext := extractExtension(e.FilePath)
			if ext != "" {
				extSet[ext]++
			}
		}

		avgEntropy := totalEntropy / float64(len(procEvents))

		score := 0.0
		var patterns []string

		// High average entropy across many files
		if avgEntropy > 7.0 && len(procEvents) >= 10 {
			score += 0.4
			patterns = append(patterns, fmt.Sprintf("high avg entropy (%.2f) across %d files", avgEntropy, len(procEvents)))
		}

		// Many files with very high entropy
		ratio := float64(highEntropyCount) / float64(len(procEvents))
		if ratio > 0.8 {
			score += 0.3
			patterns = append(patterns, fmt.Sprintf("%.0f%% files have entropy > 7.0", ratio*100))
		}

		// Targeting specific file types (documents, images, databases)
		targetExts := map[string]bool{
			".doc": true, ".docx": true, ".xls": true, ".xlsx": true,
			".ppt": true, ".pptx": true, ".pdf": true, ".txt": true,
			".jpg": true, ".png": true, ".bmp": true, ".gif": true,
			".zip": true, ".rar": true, ".7z": true,
			".sql": true, ".db": true, ".mdb": true,
			".psd": true, ".ai": true, ".dwg": true,
			".mp3": true, ".mp4": true, ".avi": true,
			".key": true, ".pem": true, ".crt": true,
		}
		targetCount := 0
		for ext, count := range extSet {
			if targetExts[ext] {
				targetCount += count
			}
		}
		if targetCount > 10 {
			score += 0.2
			patterns = append(patterns, fmt.Sprintf("targeting %d document/media files", targetCount))
		}

		// Many different file types targeted
		if len(extSet) > 5 {
			score += 0.1
			patterns = append(patterns, fmt.Sprintf("targeting %d different file types", len(extSet)))
		}

		if score >= 0.5 {
			extensions := make([]string, 0, len(extSet))
			for ext := range extSet {
				extensions = append(extensions, ext)
			}

			findings = append(findings, RansomwareFinding{
				ProcessID:     pid,
				FilesAffected: len(procEvents),
				AvgEntropy:    avgEntropy,
				MaxEntropy:    maxEntropy,
				Extensions:    extensions,
				Patterns:      patterns,
				Technique:     "T1486",
				Confidence:    score,
				Description:   fmt.Sprintf("Potential ransomware: encrypted %d files with avg entropy %.2f", len(procEvents), avgEntropy),
			})
		}
	}

	return findings
}

// ---------------------------------------------------------------------------
// Crypto mining detection
// ---------------------------------------------------------------------------

// MiningFinding represents a detected crypto mining activity.
type MiningFinding struct {
	ProcessID   uint32
	ProcessName string
	PoolURL     string
	Algorithm   string
	WorkerName  string
	WalletAddr  string
	Confidence  float64
	Evidence    []string
	Description string
}

// MiningIndicator represents a potential mining indicator.
type MiningIndicator struct {
	ProcessID   uint32
	ProcessName string
	Type        string // network, cpu, string, registry
	Value       string
	Timestamp   time.Time
}

// DetectCryptoMining analyzes behavior for crypto mining indicators.
func DetectCryptoMining(indicators []MiningIndicator) []MiningFinding {
	// Group by process
	byProc := make(map[uint32][]MiningIndicator)
	for _, ind := range indicators {
		byProc[ind.ProcessID] = append(byProc[ind.ProcessID], ind)
	}

	var findings []MiningFinding

	for pid, procInds := range byProc {
		var poolURL, algorithm, workerName, walletAddr string
		var evidence []string
		score := 0.0

		for _, ind := range procInds {
			switch ind.Type {
			case "network":
				// Check for mining pool connections
				if isMiningPool(ind.Value) {
					poolURL = ind.Value
					score += 0.4
					evidence = append(evidence, fmt.Sprintf("connection to mining pool: %s", ind.Value))
				}
				// Check for mining protocol ports
				if isMiningPort(ind.Value) {
					score += 0.2
					evidence = append(evidence, fmt.Sprintf("mining protocol port: %s", ind.Value))
				}

			case "string":
				// Check for mining-related strings
				if isMiningString(ind.Value) {
					score += 0.2
					evidence = append(evidence, fmt.Sprintf("mining string found: %s", truncate(ind.Value, 50)))

					// Extract specific mining info
					if algorithm == "" {
						if alg := extractAlgorithm(ind.Value); alg != "" {
							algorithm = alg
						}
					}
					if walletAddr == "" {
						if addr := extractWalletAddress(ind.Value); addr != "" {
							walletAddr = addr
						}
					}
					if workerName == "" {
						if worker := extractWorkerName(ind.Value); worker != "" {
							workerName = worker
						}
					}
				}

			case "cpu":
				// Sustained high CPU usage
				score += 0.15
				evidence = append(evidence, fmt.Sprintf("sustained high CPU: %s", ind.Value))

			case "registry":
				// Mining-related registry modifications
				score += 0.1
				evidence = append(evidence, fmt.Sprintf("registry modification: %s", ind.Value))
			}
		}

		if score >= 0.4 {
			findings = append(findings, MiningFinding{
				ProcessID:   pid,
				ProcessName: procInds[0].ProcessName,
				PoolURL:     poolURL,
				Algorithm:   algorithm,
				WorkerName:  workerName,
				WalletAddr:  walletAddr,
				Confidence:  score,
				Evidence:    evidence,
				Description: fmt.Sprintf("Crypto mining detected: pool=%s, algorithm=%s", poolURL, algorithm),
			})
		}
	}

	return findings
}

// ---------------------------------------------------------------------------
// Certificate manipulation detection
// ---------------------------------------------------------------------------

// CertFinding represents a detected certificate manipulation.
type CertFinding struct {
	ProcessID   uint32
	ProcessName string
	Type        string // install, export, delete, export_private
	StorePath   string
	CertSubject string
	CertHash    string
	Confidence  float64
	Description string
}

// CertEvent represents a certificate operation event.
type CertEvent struct {
	Operation   string // install, export, delete, import, enumerate
	StoreName   string // ROOT, MY, CA, etc.
	StorePath   string
	Subject     string
	Issuer      string
	Hash        string
	IsPrivateKey bool
	ProcessID   uint32
	ProcessName string
	Timestamp   time.Time
}

// DetectCertManipulation analyzes certificate operations for suspicious behavior.
func DetectCertManipulation(events []CertEvent) []CertFinding {
	var findings []CertFinding

	for _, e := range events {
		score := 0.0
		certType := ""

		switch e.Operation {
		case "install":
			// Installing a certificate into the root store is suspicious
			if strings.EqualFold(e.StoreName, "ROOT") || strings.EqualFold(e.StoreName, "CA") {
				score += 0.5
				certType = "root_ca_install"
			} else {
				score += 0.2
				certType = "cert_install"
			}

		case "export":
			if e.IsPrivateKey {
				score += 0.6
				certType = "export_private"
			} else {
				score += 0.2
				certType = "cert_export"
			}

		case "delete":
			// Deleting certificates from the root store (to disable security)
			if strings.EqualFold(e.StoreName, "ROOT") {
				score += 0.5
				certType = "root_cert_delete"
			} else {
				score += 0.1
				certType = "cert_delete"
			}

		case "import":
			if strings.EqualFold(e.StoreName, "ROOT") {
				score += 0.4
				certType = "root_ca_import"
			}
		}

		if score >= 0.3 {
			findings = append(findings, CertFinding{
				ProcessID:   e.ProcessID,
				ProcessName: e.ProcessName,
				Type:        certType,
				StorePath:   e.StorePath,
				CertSubject: e.Subject,
				CertHash:    e.Hash,
				Confidence:  score,
				Description: fmt.Sprintf("Certificate %s: %s in store %s by %s (PID %d)",
					e.Operation, e.Subject, e.StoreName, e.ProcessName, e.ProcessID),
			})
		}
	}

	return findings
}

// ---------------------------------------------------------------------------
// Key derivation and crypto API analysis
// ---------------------------------------------------------------------------

// CryptoAPIEvent represents a cryptographic API call event.
type CryptoAPIEvent struct {
	API         string // CryptDeriveKey, CryptEncrypt, BCryptGenerateKeyPair, etc.
	Algorithm   string // AES, RSA, RC4, DES, etc.
	KeySize     int
	Mode        string // CBC, ECB, GCM, etc.
	Parameters  map[string]string
	ProcessID   uint32
	ProcessName string
	Timestamp   time.Time
}

// CryptoBehaviorFinding represents a suspicious cryptographic behavior.
type CryptoBehaviorFinding struct {
	ProcessID   uint32
	ProcessName string
	Behaviors   []string
	WeakAlgos   []string
	KeySizes    []int
	Confidence  float64
	Description string
}

// DetectCryptoBehavior analyzes crypto API usage for suspicious patterns.
func DetectCryptoBehavior(events []CryptoAPIEvent) []CryptoBehaviorFinding {
	byProc := make(map[uint32][]CryptoAPIEvent)
	for _, e := range events {
		byProc[e.ProcessID] = append(byProc[e.ProcessID], e)
	}

	var findings []CryptoBehaviorFinding

	for pid, procEvents := range byProc {
		var behaviors []string
		var weakAlgos []string
		var keySizes []int
		score := 0.0

		// Track crypto patterns
		hasDeriveKey := false
		hasEncrypt := false
		hasDecrypt := false
		hasHash := false
		hasKeyExchange := false
		weakCount := 0

		for _, e := range procEvents {
			switch {
			case strings.Contains(e.API, "DeriveKey"):
				hasDeriveKey = true
			case strings.Contains(e.API, "Encrypt"):
				hasEncrypt = true
			case strings.Contains(e.API, "Decrypt"):
				hasDecrypt = true
			case strings.Contains(e.API, "Hash") || strings.Contains(e.API, "Digest"):
				hasHash = true
			case strings.Contains(e.API, "KeyExchange") || strings.Contains(e.API, "Agree"):
				hasKeyExchange = true
			}

			// Check for weak algorithms
			if isWeakAlgorithm(e.Algorithm) {
				weakAlgos = append(weakAlgos, e.Algorithm)
				weakCount++
			}

			if e.KeySize > 0 {
				keySizes = append(keySizes, e.KeySize)
			}
		}

		// Full crypto pipeline (derive → encrypt → hash)
		if hasDeriveKey && hasEncrypt {
			score += 0.2
			behaviors = append(behaviors, "key derivation + encryption pipeline")
		}

		// Ransomware pattern: derive key + encrypt many files
		if hasDeriveKey && hasEncrypt && !hasDecrypt {
			score += 0.3
			behaviors = append(behaviors, "encrypt-only pattern (no decryption)")
		}

		// Weak algorithm usage
		if weakCount > 0 {
			score += 0.15
			behaviors = append(behaviors, fmt.Sprintf("weak algorithms: %s", strings.Join(weakAlgos, ", ")))
		}

		// Small key sizes
		for _, ks := range keySizes {
			if ks < 128 {
				score += 0.1
				behaviors = append(behaviors, fmt.Sprintf("small key size: %d bits", ks))
				break
			}
		}

		// ECB mode (insecure)
		for _, e := range procEvents {
			if strings.EqualFold(e.Mode, "ECB") {
				score += 0.15
				behaviors = append(behaviors, "ECB mode usage (insecure)")
				break
			}
		}

		if score >= 0.3 {
			findings = append(findings, CryptoBehaviorFinding{
				ProcessID:   pid,
				ProcessName: procEvents[0].ProcessName,
				Behaviors:   behaviors,
				WeakAlgos:   weakAlgos,
				KeySizes:    keySizes,
				Confidence:  score,
				Description: fmt.Sprintf("Suspicious crypto behavior: %s", strings.Join(behaviors, "; ")),
			})
		}
	}

	return findings
}

// ---------------------------------------------------------------------------
// Comprehensive crypto analysis report
// ---------------------------------------------------------------------------

// CryptoReport is the comprehensive cryptographic analysis report.
type CryptoReport struct {
	Timestamp        time.Time
	Ransomware       []RansomwareFinding
	Mining           []MiningFinding
	CertManipulation []CertFinding
	CryptoBehavior   []CryptoBehaviorFinding
	CriticalCount    int
	HighCount        int
	MediumCount      int
}

// Severity returns the overall severity.
func (r *CryptoReport) Severity() string {
	if r.CriticalCount > 0 {
		return "critical"
	}
	if r.HighCount > 0 {
		return "high"
	}
	if r.MediumCount > 0 {
		return "medium"
	}
	return "low"
}

// AnalyzeCrypto performs comprehensive cryptographic behavior analysis.
func AnalyzeCrypto(entropyEvents []EntropyEvent, miningIndicators []MiningIndicator,
	certEvents []CertEvent, cryptoEvents []CryptoAPIEvent) *CryptoReport {

	report := &CryptoReport{
		Timestamp:        time.Now(),
		Ransomware:       DetectRansomware(entropyEvents),
		Mining:           DetectCryptoMining(miningIndicators),
		CertManipulation: DetectCertManipulation(certEvents),
		CryptoBehavior:   DetectCryptoBehavior(cryptoEvents),
	}

	// Count severities
	for _, f := range report.Ransomware {
		if f.Confidence >= 0.7 {
			report.CriticalCount++
		} else {
			report.HighCount++
		}
	}
	for _, f := range report.Mining {
		if f.Confidence >= 0.6 {
			report.HighCount++
		} else {
			report.MediumCount++
		}
	}
	for _, f := range report.CertManipulation {
		if f.Confidence >= 0.5 {
			report.HighCount++
		} else {
			report.MediumCount++
		}
	}

	return report
}

// ---------------------------------------------------------------------------
// Utility functions
// ---------------------------------------------------------------------------

// ShannonEntropy calculates the Shannon entropy of a byte slice.
func ShannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	freq := make(map[byte]float64)
	for _, b := range data {
		freq[b]++
	}
	length := float64(len(data))
	entropy := 0.0
	for _, count := range freq {
		p := count / length
		if p > 0 {
			entropy -= p * math.Log2(p)
		}
	}
	return entropy
}

// ShannonEntropyUint32 calculates entropy for a uint32 slice (for larger blocks).
func ShannonEntropyUint32(data []uint32) float64 {
	if len(data) == 0 {
		return 0
	}
	freq := make(map[uint32]float64)
	for _, v := range data {
		freq[v]++
	}
	length := float64(len(data))
	entropy := 0.0
	for _, count := range freq {
		p := count / length
		if p > 0 {
			entropy -= p * math.Log2(p)
		}
	}
	return entropy
}

func extractExtension(path string) string {
	idx := strings.LastIndex(path, ".")
	if idx < 0 || idx >= len(path)-1 {
		return ""
	}
	return strings.ToLower(path[idx:])
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

// Mining pool domains (publicly known)
var miningPoolDomains = []string{
	"stratum+tcp://", "stratum+ssl://",
	"pool.", "mining.", "hash.",
	"nanopool.org", "ethermine.org", "f2pool.com",
	"antpool.com", "slushpool.com", "nicehash.com",
	"minergate.com", "2miners.com", "hiveon.com",
	"viabtc.com", "btc.com", "poolin.com",
	"xmrpool.", "moneropool.", "grinpool.",
	"coinhive.com", "coin-hive.com", "crypto-loot.com",
	"webminepool.", "jsecoin.com", "cryptonight.",
}

func isMiningPool(s string) bool {
	sLower := strings.ToLower(s)
	for _, pool := range miningPoolDomains {
		if strings.Contains(sLower, strings.ToLower(pool)) {
			return true
		}
	}
	return false
}

func isMiningPort(s string) bool {
	miningPorts := map[string]bool{
		"3333": true, "4444": true, "5555": true,
		"7777": true, "8888": true, "9999": true,
		"14433": true, "14444": true, "45560": true,
		"45700": true,
	}
	return miningPorts[s]
}

var miningStrings = []string{
	"stratum+tcp", "stratum+ssl", "miningrig",
	"cryptonight", "randomx", "ethash", "equihash",
	"sha256d", "scrypt", "x11", "x13", "x15",
	"getwork", "getblocktemplate", "mining.subscribe",
	"mining.authorize", "worker", "wallet",
	"coinhive", "crypto-loot", "jsecoin",
	"xmrig", "ccminer", "cgminer", "bfgminer",
	"ethminer", "teamredminer", "nbminer", "gminer",
	"nicehash", "nanopool", "ethermine",
}

func isMiningString(s string) bool {
	sLower := strings.ToLower(s)
	for _, ms := range miningStrings {
		if strings.Contains(sLower, ms) {
			return true
		}
	}
	return false
}

func extractAlgorithm(s string) string {
	algorithms := map[string]string{
		"cryptonight":   "CryptoNight",
		"randomx":       "RandomX",
		"ethash":        "Ethash",
		"equihash":      "Equihash",
		"sha256":        "SHA-256",
		"scrypt":        "Scrypt",
		"x11":           "X11",
		"x13":           "X13",
		"x15":           "X15",
		"kawpow":        "KawPow",
		"autolykos":     "Autolykos",
		"firopow":       "FiroPow",
	}
	sLower := strings.ToLower(s)
	for key, alg := range algorithms {
		if strings.Contains(sLower, key) {
			return alg
		}
	}
	return ""
}

func extractWalletAddress(s string) string {
	// Simple wallet address patterns
	// Bitcoin: starts with 1, 3, or bc1
	// Ethereum: starts with 0x followed by 40 hex chars
	// Monero: starts with 4
	patterns := []struct {
		prefix string
		length int
	}{
		{"0x", 42},
		{"bc1", 42},
		{"1", 34},
		{"3", 34},
		{"4", 95}, // Monero
	}
	for _, p := range patterns {
		idx := strings.Index(s, p.prefix)
		if idx >= 0 && idx+p.length <= len(s) {
			candidate := s[idx : idx+p.length]
			if isValidWalletFormat(candidate, p.prefix) {
				return candidate
			}
		}
	}
	return ""
}

func isValidWalletFormat(s, prefix string) bool {
	if !strings.HasPrefix(s, prefix) {
		return false
	}
	// Check that remaining chars are valid
	for _, c := range s[len(prefix):] {
		if !isHexOrBase58(c) {
			return false
		}
	}
	return true
}

func isHexOrBase58(c rune) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func extractWorkerName(s string) string {
	// Look for worker name patterns in mining strings
	idx := strings.Index(strings.ToLower(s), "worker")
	if idx >= 0 {
		// Try to extract the worker name after "worker"
		rest := s[idx+6:]
		if len(rest) > 0 && rest[0] == '.' {
			rest = rest[1:]
		}
		end := strings.IndexAny(rest, " ,;:\"'")
		if end > 0 {
			return rest[:end]
		}
		if len(rest) > 0 && len(rest) < 64 {
			return rest
		}
	}
	return ""
}

func isWeakAlgorithm(algo string) bool {
	weakAlgos := map[string]bool{
		"RC4": true, "RC2": true, "DES": true, "3DES": true,
		"MD5": true, "SHA1": true, "SHA-1": true,
		"ECB": true,
	}
	return weakAlgos[strings.ToUpper(algo)]
}

// Ensure imports are used
var (
	_ = binary.BigEndian
	_ = fmt.Sprintf
	_ = sync.Mutex{}
)
