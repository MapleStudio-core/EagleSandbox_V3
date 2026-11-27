// Package netanalysis provides deep network behavior analysis for EagleSandbox.
//
// It detects C2 communication patterns, DNS tunneling, ICMP tunneling,
// HTTP beaconing, data exfiltration, domain generation algorithms (DGA),
// and other network-based evasion and attack techniques.
//
// SECURITY: This module is for DEFENSIVE analysis only. It monitors and
// classifies network behavior of samples running inside the sandbox.
package netanalysis

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

// ---------------------------------------------------------------------------
// Connection tracking
// ---------------------------------------------------------------------------

// ConnDirection indicates the direction of a network connection.
type ConnDirection int

const (
	DirOutbound   ConnDirection = iota // Sample → external
	DirInbound                         // External → sample
	DirInternal                        // Sample → sample (lateral movement)
)

// ConnState tracks the lifecycle state of a connection.
type ConnState int

const (
	StateNew        ConnState = iota
	StateEstablished
	StateClosed
	StateReset
	StateTimeout
)

// ConnMeta holds metadata about a single network connection.
type ConnMeta struct {
	SrcIP       net.IP
	SrcPort     uint16
	DstIP       net.IP
	DstPort     uint16
	Protocol    string // tcp, udp, icmp, raw
	Direction   ConnDirection
	State       ConnState
	StartTime   time.Time
	LastSeen    time.Time
	BytesSent   uint64
	BytesRecv   uint64
	PacketsSent uint64
	PacketsRecv uint64
	ProcessID   uint32
	ProcessName string
	Domain      string // resolved domain name (if available)
	TLSVersion  string // TLS version if applicable
	TLSSNI      string // TLS Server Name Indication
	JA3Hash     string // JA3 fingerprint hash
	JA3SHash    string // JA3S fingerprint hash (server)
	HTTPMethod  string
	HTTPPath    string
	HTTPUA      string // User-Agent
	DNSQuery    string
	DNSType     string // A, AAAA, MX, TXT, etc.
	DNSAnswer   []string
}

// ConnTracker tracks all network connections made by the sample.
type ConnTracker struct {
	mu       sync.RWMutex
	conns    map[string]*ConnMeta // key: "proto:src:dst:port"
	byProc   map[uint32][]string  // process ID → connection keys
	byDomain map[string][]string  // domain → connection keys
	dnsCache map[string]net.IP    // domain → IP resolution cache
}

// NewConnTracker creates a new connection tracker.
func NewConnTracker() *ConnTracker {
	return &ConnTracker{
		conns:    make(map[string]*ConnMeta),
		byProc:   make(map[uint32][]string),
		byDomain: make(map[string][]string),
		dnsCache: make(map[string]net.IP),
	}
}

func connKey(m *ConnMeta) string {
	return fmt.Sprintf("%s:%s:%d:%s:%d",
		m.Protocol, m.SrcIP, m.SrcPort, m.DstIP, m.DstPort)
}

// Record records or updates a connection.
func (ct *ConnTracker) Record(m *ConnMeta) {
	ct.mu.Lock()
	defer ct.mu.Unlock()

	key := connKey(m)
	if existing, ok := ct.conns[key]; ok {
		existing.LastSeen = m.LastSeen
		existing.BytesSent += m.BytesSent
		existing.BytesRecv += m.BytesRecv
		existing.PacketsSent += m.PacketsSent
		existing.PacketsRecv += m.PacketsRecv
		existing.State = m.State
		return
	}

	ct.conns[key] = m
	ct.byProc[m.ProcessID] = append(ct.byProc[m.ProcessID], key)
	if m.Domain != "" {
		ct.byDomain[m.Domain] = append(ct.byDomain[m.Domain], key)
	}
}

// ResolveDNS caches a DNS resolution.
func (ct *ConnTracker) ResolveDNS(domain string, ip net.IP) {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	ct.dnsCache[strings.ToLower(domain)] = ip
}

// ConnectionsByProcess returns all connections for a given process.
func (ct *ConnTracker) ConnectionsByProcess(pid uint32) []*ConnMeta {
	ct.mu.RLock()
	defer ct.mu.RUnlock()

	keys := ct.byProc[pid]
	result := make([]*ConnMeta, 0, len(keys))
	for _, k := range keys {
		if c, ok := ct.conns[k]; ok {
			result = append(result, c)
		}
	}
	return result
}

// ConnectionsByDomain returns all connections to a given domain.
func (ct *ConnTracker) ConnectionsByDomain(domain string) []*ConnMeta {
	ct.mu.RLock()
	defer ct.mu.RUnlock()

	keys := ct.byDomain[strings.ToLower(domain)]
	result := make([]*ConnMeta, 0, len(keys))
	for _, k := range keys {
		if c, ok := ct.conns[k]; ok {
			result = append(result, c)
		}
	}
	return result
}

// AllConnections returns a snapshot of all tracked connections.
func (ct *ConnTracker) AllConnections() []*ConnMeta {
	ct.mu.RLock()
	defer ct.mu.RUnlock()

	result := make([]*ConnMeta, 0, len(ct.conns))
	for _, c := range ct.conns {
		result = append(result, c)
	}
	return result
}

// UniqueDomains returns all unique domains contacted.
func (ct *ConnTracker) UniqueDomains() []string {
	ct.mu.RLock()
	defer ct.mu.RUnlock()

	domains := make([]string, 0, len(ct.byDomain))
	for d := range ct.byDomain {
		domains = append(domains, d)
	}
	sort.Strings(domains)
	return domains
}

// UniqueIPs returns all unique destination IPs contacted.
func (ct *ConnTracker) UniqueIPs() []net.IP {
	ct.mu.RLock()
	defer ct.mu.RUnlock()

	seen := make(map[string]net.IP)
	for _, c := range ct.conns {
		key := c.DstIP.String()
		if _, ok := seen[key]; !ok {
			seen[key] = c.DstIP
		}
	}
	result := make([]net.IP, 0, len(seen))
	for _, ip := range seen {
		result = append(result, ip)
	}
	return result
}

// ---------------------------------------------------------------------------
// DNS tunneling detection
// ---------------------------------------------------------------------------

// DNSTunnelFinding represents a detected DNS tunneling attempt.
type DNSTunnelFinding struct {
	Domain       string
	QueryType    string
	Entropy      float64
	SubdomainLen int
	LabelCount   int
	TotalLen     int
	Score        float64 // 0-1, higher = more suspicious
	Reason       string
}

// DetectDNSTunneling analyzes DNS queries for tunneling indicators.
// DNS tunneling encodes data in subdomain labels, producing high-entropy,
// long subdomain names with unusual label patterns.
func DetectDNSTunneling(queries []string) []DNSTunnelFinding {
	var findings []DNSTunnelFinding

	for _, q := range queries {
		q = strings.TrimSuffix(strings.ToLower(q), ".")
		parts := strings.Split(q, ".")
		if len(parts) < 2 {
			continue
		}

		// Extract the subdomain portion (everything before the registered domain)
		var subdomain string
		if len(parts) > 2 {
			subdomain = strings.Join(parts[:len(parts)-2], ".")
		} else {
			subdomain = parts[0]
		}

		entropy := shannonEntropy(subdomain)
		labelCount := len(strings.Split(subdomain, "."))
		totalLen := len(subdomain)
		maxLabelLen := 0
		for _, label := range strings.Split(subdomain, ".") {
			if len(label) > maxLabelLen {
				maxLabelLen = len(label)
			}
		}

		score := 0.0
		var reasons []string

		// High entropy in subdomain (data encoding indicator)
		if entropy > 4.0 {
			score += 0.3
			reasons = append(reasons, fmt.Sprintf("high entropy (%.2f)", entropy))
		}
		if entropy > 5.0 {
			score += 0.2
			reasons = append(reasons, "very high entropy")
		}

		// Long subdomain (data volume indicator)
		if totalLen > 50 {
			score += 0.2
			reasons = append(reasons, fmt.Sprintf("long subdomain (%d chars)", totalLen))
		}
		if totalLen > 100 {
			score += 0.15
		}

		// Many labels (structured data encoding)
		if labelCount > 5 {
			score += 0.15
			reasons = append(reasons, fmt.Sprintf("many labels (%d)", labelCount))
		}

		// Long individual labels (exceeds normal subdomain patterns)
		if maxLabelLen > 30 {
			score += 0.15
			reasons = append(reasons, fmt.Sprintf("long label (%d chars)", maxLabelLen))
		}

		// Base64/hex character patterns
		if isBase64Like(subdomain) {
			score += 0.1
			reasons = append(reasons, "base64-like encoding detected")
		}

		if score >= 0.4 {
			findings = append(findings, DNSTunnelFinding{
				Domain:       q,
				Entropy:      entropy,
				SubdomainLen: totalLen,
				LabelCount:   labelCount,
				TotalLen:     totalLen,
				Score:        score,
				Reason:       strings.Join(reasons, "; "),
			})
		}
	}

	return findings
}

// ---------------------------------------------------------------------------
// ICMP tunneling detection
// ---------------------------------------------------------------------------

// ICMPTunnelFinding represents a detected ICMP tunneling attempt.
type ICMPTunnelFinding struct {
	TargetIP     string
	PacketCount  uint64
	AvgPayloadSz float64
	MaxPayloadSz int
	TotalBytes   uint64
	Interval     time.Duration // average interval between packets
	Score        float64
	Reason       string
}

// DetectICMPTunneling analyzes ICMP traffic patterns for tunneling.
func DetectICMPTunneling(packets []ICMPPacket) []ICMPTunnelFinding {
	// Group by destination IP
	byDst := make(map[string][]ICMPPacket)
	for _, p := range packets {
		byDst[p.DstIP] = append(byDst[p.DstIP], p)
	}

	var findings []ICMPTunnelFinding
	for dst, pkts := range byDst {
		if len(pkts) < 10 {
			continue // too few packets to be tunneling
		}

		var totalPayload int
		maxPayload := 0
		for _, p := range pkts {
			totalPayload += p.PayloadSize
			if p.PayloadSize > maxPayload {
				maxPayload = p.PayloadSize
			}
		}
		avgPayload := float64(totalPayload) / float64(len(pkts))

		// Calculate interval regularity
		sort.Slice(pkts, func(i, j int) bool {
			return pkts[i].Timestamp.Before(pkts[j].Timestamp)
		})
		var totalInterval time.Duration
		for i := 1; i < len(pkts); i++ {
			totalInterval += pkts[i].Timestamp.Sub(pkts[i-1].Timestamp)
		}
		avgInterval := totalInterval / time.Duration(len(pkts)-1)

		score := 0.0
		var reasons []string

		// Large ICMP payloads (normal ping = 32-64 bytes)
		if avgPayload > 100 {
			score += 0.3
			reasons = append(reasons, fmt.Sprintf("large avg payload (%.0f bytes)", avgPayload))
		}
		if avgPayload > 500 {
			score += 0.2
		}

		// High packet count
		if len(pkts) > 50 {
			score += 0.2
			reasons = append(reasons, fmt.Sprintf("high packet count (%d)", len(pkts)))
		}

		// Regular interval (beaconing pattern)
		if avgInterval > 0 {
			variance := intervalVariance(pkts)
			if variance < 0.1 { // very regular
				score += 0.2
				reasons = append(reasons, "regular beaconing interval")
			}
		}

		// High total data volume
		if totalPayload > 10000 {
			score += 0.15
			reasons = append(reasons, fmt.Sprintf("high data volume (%d bytes)", totalPayload))
		}

		if score >= 0.4 {
			findings = append(findings, ICMPTunnelFinding{
				TargetIP:     dst,
				PacketCount:  uint64(len(pkts)),
				AvgPayloadSz: avgPayload,
				MaxPayloadSz: maxPayload,
				TotalBytes:   uint64(totalPayload),
				Interval:     avgInterval,
				Score:        score,
				Reason:       strings.Join(reasons, "; "),
			})
		}
	}

	return findings
}

// ICMPPacket represents a captured ICMP packet.
type ICMPPacket struct {
	SrcIP       string
	DstIP       string
	Type        uint8
	Code        uint8
	PayloadSize int
	Timestamp   time.Time
}

// ---------------------------------------------------------------------------
// HTTP beaconing detection
// ---------------------------------------------------------------------------

// BeaconFinding represents a detected HTTP beaconing pattern.
type BeaconFinding struct {
	TargetURL    string
	Host         string
	RequestCount int
	Interval     time.Duration // average interval between requests
	Jitter       float64       // interval variance (0=perfect, 1=highly variable)
	Method       string
	Path         string
	UserAgent    string
	Score        float64
	Reason       string
}

// HTTPRequest represents a captured HTTP request.
type HTTPRequest struct {
	Method    string
	URL       string
	Host      string
	Path      string
	UserAgent string
	BodySize  int
	Timestamp time.Time
	ProcessID uint32
}

// DetectHTTPBeaconing analyzes HTTP request patterns for C2 beaconing.
func DetectHTTPBeaconing(requests []HTTPRequest) []BeaconFinding {
	// Group by host+path
	type endpoint struct {
		Host string
		Path string
	}
	byEndpoint := make(map[endpoint][]HTTPRequest)
	for _, r := range requests {
		if r.Method != "GET" && r.Method != "POST" {
			continue
		}
		ep := endpoint{Host: r.Host, Path: r.Path}
		byEndpoint[ep] = append(byEndpoint[ep], r)
	}

	var findings []BeaconFinding
	for ep, reqs := range byEndpoint {
		if len(reqs) < 3 {
			continue // need at least 3 requests to detect beaconing
		}

		// Sort by timestamp
		sort.Slice(reqs, func(i, j int) bool {
			return reqs[i].Timestamp.Before(reqs[j].Timestamp)
		})

		// Calculate intervals
		intervals := make([]time.Duration, 0, len(reqs)-1)
		for i := 1; i < len(reqs); i++ {
			intervals = append(intervals, reqs[i].Timestamp.Sub(reqs[i-1].Timestamp))
		}

		if len(intervals) == 0 {
			continue
		}

		// Average interval
		var totalInterval time.Duration
		for _, iv := range intervals {
			totalInterval += iv
		}
		avgInterval := totalInterval / time.Duration(len(intervals))

		// Calculate jitter (coefficient of variation)
		jitter := intervalCoefficientOfVariation(intervals)

		score := 0.0
		var reasons []string

		// Multiple requests to same endpoint
		if len(reqs) >= 5 {
			score += 0.2
			reasons = append(reasons, fmt.Sprintf("repeated requests (%d)", len(reqs)))
		}
		if len(reqs) >= 10 {
			score += 0.1
		}

		// Regular interval (low jitter)
		if jitter < 0.3 && avgInterval > 5*time.Second {
			score += 0.3
			reasons = append(reasons, fmt.Sprintf("regular interval (%v, jitter=%.2f)", avgInterval.Round(time.Second), jitter))
		}

		// POST requests with consistent body size (data upload)
		if ep.Path != "" && reqs[0].Method == "POST" {
			sizes := make(map[int]int)
			for _, r := range reqs {
				sizes[r.BodySize]++
			}
			if len(sizes) <= 2 { // very few distinct body sizes
				score += 0.15
				reasons = append(reasons, "consistent POST body size")
			}
		}

		// Suspicious User-Agent
		if reqs[0].UserAgent != "" {
			if isSuspiciousUA(reqs[0].UserAgent) {
				score += 0.15
				reasons = append(reasons, "suspicious User-Agent")
			}
		}

		// Short path (often used in C2)
		if len(ep.Path) <= 5 && ep.Path != "/" {
			score += 0.1
			reasons = append(reasons, "short C2-style path")
		}

		if score >= 0.4 {
			findings = append(findings, BeaconFinding{
				TargetURL:    fmt.Sprintf("%s%s", ep.Host, ep.Path),
				Host:         ep.Host,
				RequestCount: len(reqs),
				Interval:     avgInterval,
				Jitter:       jitter,
				Method:       reqs[0].Method,
				Path:         ep.Path,
				UserAgent:    reqs[0].UserAgent,
				Score:        score,
				Reason:       strings.Join(reasons, "; "),
			})
		}
	}

	return findings
}

// ---------------------------------------------------------------------------
// DGA (Domain Generation Algorithm) detection
// ---------------------------------------------------------------------------

// DGAFinding represents a detected DGA domain.
type DGAFinding struct {
	Domain      string
	TLD         string
	Entropy     float64
	ConsonantR  float64 // consonant ratio
	DigitRatio  float64
	Score       float64
	Reason      string
}

// DetectDGA analyzes domains for DGA characteristics.
func DetectDGA(domains []string) []DGAFinding {
	var findings []DGAFinding

	for _, d := range domains {
		d = strings.TrimSuffix(strings.ToLower(d), ".")
		parts := strings.Split(d, ".")
		if len(parts) < 2 {
			continue
		}

		sld := parts[len(parts)-2] // second-level domain
		tld := parts[len(parts)-1]

		if len(sld) < 6 {
			continue // too short for DGA
		}

		entropy := shannonEntropy(sld)
		consonantRatio := consonantRatio(sld)
		digitRatio := digitRatio(sld)

		score := 0.0
		var reasons []string

		// High entropy in domain name
		if entropy > 3.5 {
			score += 0.25
			reasons = append(reasons, fmt.Sprintf("high entropy (%.2f)", entropy))
		}

		// High consonant ratio (random-looking)
		if consonantRatio > 0.7 {
			score += 0.2
			reasons = append(reasons, fmt.Sprintf("high consonant ratio (%.2f)", consonantRatio))
		}

		// Mixed digits and letters
		if digitRatio > 0.1 && digitRatio < 0.5 {
			score += 0.15
			reasons = append(reasons, fmt.Sprintf("mixed digits (%.0f%%)", digitRatio*100))
		}

		// Long domain name
		if len(sld) > 15 {
			score += 0.15
			reasons = append(reasons, fmt.Sprintf("long SLD (%d chars)", len(sld)))
		}

		// Unusual TLD
		if isUnusualTLD(tld) {
			score += 0.1
			reasons = append(reasons, fmt.Sprintf("unusual TLD (.%s)", tld))
		}

		// No common bigrams (not a real word)
		if !hasCommonBigrams(sld) {
			score += 0.15
			reasons = append(reasons, "no common letter patterns")
		}

		if score >= 0.5 {
			findings = append(findings, DGAFinding{
				Domain:     d,
				TLD:        tld,
				Entropy:    entropy,
				ConsonantR: consonantRatio,
				DigitRatio: digitRatio,
				Score:      score,
				Reason:     strings.Join(reasons, "; "),
			})
		}
	}

	return findings
}

// ---------------------------------------------------------------------------
// Data exfiltration detection
// ---------------------------------------------------------------------------

// ExfilFinding represents a potential data exfiltration event.
type ExfilFinding struct {
	Target     string
	Protocol   string
	TotalBytes uint64
	Duration   time.Duration
	Rate       float64 // bytes per second
	Method     string  // DNS, HTTP, ICMP, FTP, SMTP, etc.
	Score      float64
	Reason     string
}

// DetectDataExfiltration analyzes traffic patterns for exfiltration.
func DetectDataExfiltration(conns []*ConnMeta) []ExfilFinding {
	var findings []ExfilFinding

	// Group by destination
	byDst := make(map[string][]*ConnMeta)
	for _, c := range conns {
		key := c.DstIP.String()
		byDst[key] = append(byDst[key], c)
	}

	for dst, dstConns := range byDst {
		var totalSent uint64
		var totalRecv uint64
		var earliest, latest time.Time

		for i, c := range dstConns {
			totalSent += c.BytesSent
			totalRecv += c.BytesRecv
			if i == 0 || c.StartTime.Before(earliest) {
				earliest = c.StartTime
			}
			if i == 0 || c.LastSeen.After(latest) {
				latest = c.LastSeen
			}
		}

		duration := latest.Sub(earliest)
		if duration <= 0 {
			duration = time.Second
		}
		rate := float64(totalSent) / duration.Seconds()

		score := 0.0
		var reasons []string
		method := dstConns[0].Protocol

		// Large outbound data volume
		if totalSent > 10*1024*1024 { // > 10MB
			score += 0.3
			reasons = append(reasons, fmt.Sprintf("large outbound (%.1f MB)", float64(totalSent)/(1024*1024)))
		}

		// Asymmetric traffic (much more sent than received)
		if totalRecv > 0 {
			ratio := float64(totalSent) / float64(totalRecv)
			if ratio > 10 {
				score += 0.25
				reasons = append(reasons, fmt.Sprintf("high send/recv ratio (%.1f)", ratio))
			}
		} else if totalSent > 1024 {
			score += 0.2
			reasons = append(reasons, "outbound only (no response data)")
		}

		// DNS-based exfiltration (large DNS traffic)
		if method == "udp" && dstConns[0].DstPort == 53 && totalSent > 100*1024 {
			score += 0.3
			method = "DNS"
			reasons = append(reasons, "DNS exfiltration (large DNS payload)")
		}

		// Unusual ports
		if isUnusualPort(dstConns[0].DstPort) {
			score += 0.1
			reasons = append(reasons, fmt.Sprintf("unusual port (%d)", dstConns[0].DstPort))
		}

		// High sustained rate
		if rate > 100*1024 { // > 100 KB/s sustained
			score += 0.15
			reasons = append(reasons, fmt.Sprintf("high sustained rate (%.1f KB/s)", rate/1024))
		}

		if score >= 0.4 {
			findings = append(findings, ExfilFinding{
				Target:     dst,
				Protocol:   dstConns[0].Protocol,
				TotalBytes: totalSent,
				Duration:   duration,
				Rate:       rate,
				Method:     method,
				Score:      score,
				Reason:     strings.Join(reasons, "; "),
			})
		}
	}

	return findings
}

// ---------------------------------------------------------------------------
// TLS fingerprinting
// ---------------------------------------------------------------------------

// TLSFinding represents a TLS-related finding.
type TLSFinding struct {
	Target     string
	JA3Hash    string
	JA3SHash   string
	Version    string
	Ciphers    []string
	Extensions []string
	SNI        string
	Score      float64
	Reason     string
}

// DetectTLSAnomalies checks TLS connections for suspicious characteristics.
func DetectTLSAnomalies(conns []*ConnMeta) []TLSFinding {
	var findings []TLSFinding

	for _, c := range conns {
		if c.TLSVersion == "" && c.JA3Hash == "" {
			continue
		}

		score := 0.0
		var reasons []string

		// Old TLS version
		if c.TLSVersion == "1.0" || c.TLSVersion == "1.1" {
			score += 0.2
			reasons = append(reasons, fmt.Sprintf("deprecated TLS version (%s)", c.TLSVersion))
		}

		// No SNI (suspicious for modern clients)
		if c.TLSSNI == "" && c.TLSVersion != "" {
			score += 0.15
			reasons = append(reasons, "no TLS SNI")
		}

		// Known malicious JA3 fingerprints
		if isKnownMaliciousJA3(c.JA3Hash) {
			score += 0.4
			reasons = append(reasons, "known malicious JA3 fingerprint")
		}

		if score >= 0.3 {
			findings = append(findings, TLSFinding{
				Target:   c.DstIP.String(),
				JA3Hash:  c.JA3Hash,
				JA3SHash: c.JA3SHash,
				Version:  c.TLSVersion,
				SNI:      c.TLSSNI,
				Score:    score,
				Reason:   strings.Join(reasons, "; "),
			})
		}
	}

	return findings
}

// ---------------------------------------------------------------------------
// Network analysis report
// ---------------------------------------------------------------------------

// NetworkReport is the comprehensive network analysis report.
type NetworkReport struct {
	Timestamp      time.Time
	TotalConns     int
	UniqueIPs      int
	UniqueDomains  int
	TotalBytesSent uint64
	TotalBytesRecv uint64

	DNSTunneling   []DNSTunnelFinding
	ICMPTunneling  []ICMPTunnelFinding
	HTTPBeaconing  []BeaconFinding
	DGADomains     []DGAFinding
	Exfiltration   []ExfilFinding
	TLSAnomalies   []TLSFinding

	CriticalCount  int
	HighCount      int
	MediumCount    int
	LowCount       int
}

// Severity returns the overall severity of the network report.
func (r *NetworkReport) Severity() string {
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

// AnalyzeNetwork performs comprehensive network analysis.
func AnalyzeNetwork(tracker *ConnTracker, dnsQueries []string,
	icmpPackets []ICMPPacket, httpReqs []HTTPRequest) *NetworkReport {

	report := &NetworkReport{
		Timestamp:     time.Now(),
		TotalConns:    len(tracker.AllConnections()),
		UniqueIPs:     len(tracker.UniqueIPs()),
		UniqueDomains: len(tracker.UniqueDomains()),
	}

	// Calculate totals
	for _, c := range tracker.AllConnections() {
		report.TotalBytesSent += c.BytesSent
		report.TotalBytesRecv += c.BytesRecv
	}

	// Run all detectors
	report.DNSTunneling = DetectDNSTunneling(dnsQueries)
	report.ICMPTunneling = DetectICMPTunneling(icmpPackets)
	report.HTTPBeaconing = DetectHTTPBeaconing(httpReqs)
	report.DGADomains = DetectDGA(tracker.UniqueDomains())
	report.Exfiltration = DetectDataExfiltration(tracker.AllConnections())
	report.TLSAnomalies = DetectTLSAnomalies(tracker.AllConnections())

	// Count severities
	for _, f := range report.DNSTunneling {
		if f.Score >= 0.7 {
			report.CriticalCount++
		} else if f.Score >= 0.5 {
			report.HighCount++
		} else {
			report.MediumCount++
		}
	}
	for _, f := range report.HTTPBeaconing {
		if f.Score >= 0.7 {
			report.CriticalCount++
		} else if f.Score >= 0.5 {
			report.HighCount++
		} else {
			report.MediumCount++
		}
	}
	for _, f := range report.Exfiltration {
		if f.Score >= 0.7 {
			report.CriticalCount++
		} else if f.Score >= 0.5 {
			report.HighCount++
		} else {
			report.MediumCount++
		}
	}
	for _, f := range report.DGADomains {
		if f.Score >= 0.7 {
			report.HighCount++
		} else {
			report.MediumCount++
		}
	}
	for _, f := range report.TLSAnomalies {
		if f.Score >= 0.5 {
			report.HighCount++
		} else {
			report.LowCount++
		}
	}

	return report
}

// ---------------------------------------------------------------------------
// Utility functions
// ---------------------------------------------------------------------------

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[rune]float64)
	for _, c := range s {
		freq[c]++
	}
	length := float64(len([]rune(s)))
	entropy := 0.0
	for _, count := range freq {
		p := count / length
		if p > 0 {
			entropy -= p * math.Log2(p)
		}
	}
	return entropy
}

func consonantRatio(s string) float64 {
	consonants := "bcdfghjklmnpqrstvwxyz"
	if len(s) == 0 {
		return 0
	}
	count := 0
	for _, c := range strings.ToLower(s) {
		if strings.ContainsRune(consonants, c) {
			count++
		}
	}
	return float64(count) / float64(len(s))
}

func digitRatio(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	count := 0
	for _, c := range s {
		if unicode.IsDigit(c) {
			count++
		}
	}
	return float64(count) / float64(len(s))
}

func isBase64Like(s string) bool {
	base64Chars := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
	matchCount := 0
	for _, c := range s {
		if strings.ContainsRune(base64Chars, c) {
			matchCount++
		}
	}
	return len(s) > 0 && float64(matchCount)/float64(len(s)) > 0.9
}

func isSuspiciousUA(ua string) bool {
	suspicious := []string{
		"Mozilla/4.0", "Mozilla/5.0 (compatible; MSIE 6.0",
		"Microsoft BITS", "WinHTTP", "Python-urllib",
		"curl/", "wget/", "Go-http-client", "PowerShell",
		"AutoIt", "InnoSetup", "NSIS",
	}
	uaLower := strings.ToLower(ua)
	for _, s := range suspicious {
		if strings.Contains(uaLower, strings.ToLower(s)) {
			return true
		}
	}
	return false
}

func isUnusualTLD(tld string) bool {
	commonTLDs := map[string]bool{
		"com": true, "org": true, "net": true, "edu": true, "gov": true,
		"info": true, "biz": true, "io": true, "co": true, "us": true,
		"uk": true, "de": true, "cn": true, "ru": true, "jp": true,
	}
	return !commonTLDs[tld]
}

func isUnusualPort(port uint16) bool {
	commonPorts := map[uint16]bool{
		20: true, 21: true, 22: true, 23: true, 25: true,
		53: true, 80: true, 110: true, 143: true, 443: true,
		465: true, 587: true, 993: true, 995: true, 3389: true,
		8080: true, 8443: true,
	}
	return !commonPorts[port] && port > 0
}

var commonBigrams = []string{
	"th", "he", "in", "er", "an", "re", "on", "at", "en", "nd",
	"ti", "es", "or", "te", "of", "ed", "is", "it", "al", "ar",
	"st", "to", "nt", "ng", "se", "ha", "as", "ou", "io", "le",
	"ve", "co", "li", "ri", "ro", "ic", "ne", "ea", "ra", "ce",
}

func hasCommonBigrams(s string) bool {
	s = strings.ToLower(s)
	for _, bg := range commonBigrams {
		if strings.Contains(s, bg) {
			return true
		}
	}
	return false
}

func intervalVariance(packets []ICMPPacket) float64 {
	if len(packets) < 3 {
		return 1.0
	}
	intervals := make([]float64, 0, len(packets)-1)
	for i := 1; i < len(packets); i++ {
		intervals = append(intervals, packets[i].Timestamp.Sub(packets[i-1].Timestamp).Seconds())
	}
	mean := 0.0
	for _, v := range intervals {
		mean += v
	}
	mean /= float64(len(intervals))
	if mean == 0 {
		return 0
	}
	variance := 0.0
	for _, v := range intervals {
		d := v - mean
		variance += d * d
	}
	variance /= float64(len(intervals))
	// Return coefficient of variation
	return math.Sqrt(variance) / mean
}

func intervalCoefficientOfVariation(intervals []time.Duration) float64 {
	if len(intervals) < 2 {
		return 1.0
	}
	vals := make([]float64, len(intervals))
	mean := 0.0
	for i, d := range intervals {
		vals[i] = d.Seconds()
		mean += vals[i]
	}
	mean /= float64(len(vals))
	if mean == 0 {
		return 0
	}
	variance := 0.0
	for _, v := range vals {
		d := v - mean
		variance += d * d
	}
	variance /= float64(len(vals))
	return math.Sqrt(variance) / mean
}

func isKnownMaliciousJA3(ja3 string) bool {
	// Known malicious JA3 fingerprints (publicly documented)
	knownMalicious := map[string]bool{
		// These are placeholder hashes - in production, this would be
		// populated from threat intelligence feeds
		"e7d705a3286e19ea42f587b344ee6865": true, // Cobalt Strike default
		"4d7a28d6f2263ed61de88caeb4e6b867": true, // Metasploit default
	}
	return knownMalicious[ja3]
}

// Ensure imports are used
var (
	_ = sha256.New
	_ = binary.BigEndian
	_ = regexp.Compile
)
