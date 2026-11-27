// Package threatintel provides threat intelligence integration for EagleSandbox.
//
// It queries multiple threat intelligence sources to enrich analysis results
// with reputation data, known malware family associations, and community reports.
package threatintel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

// SourceType defines a threat intelligence source type.
type SourceType string

const (
	SourceVirusTotal  SourceType = "virustotal"
	SourceAbuseIPDB   SourceType = "abuseipdb"
	SourceAlienVault  SourceType = "alienvault"
	SourceURLhaus     SourceType = "urlhaus"
	SourceMalwareBazaar SourceType = "malwarebazaar"
	SourceHybridAnalysis SourceType = "hybrid_analysis"
	SourceAnyRun      SourceType = "anyrun"
	SourceJoeSandbox  SourceType = "joe_sandbox"
	SourceCAPE        SourceType = "cape"
	SourceTriage      SourceType = "triage"
	SourceLocal       SourceType = "local"
)

// QueryType defines what is being queried.
type QueryType string

const (
	QueryHash    QueryType = "hash"
	QueryIP      QueryType = "ip"
	QueryDomain  QueryType = "domain"
	QueryURL     QueryType = "url"
)

// SourceConfig configures a threat intelligence source.
type SourceConfig struct {
	Type     SourceType    `json:"type"`
	APIKey   string        `json:"api_key"`
	BaseURL  string        `json:"base_url"`
	Enabled  bool          `json:"enabled"`
	Timeout  time.Duration `json:"timeout"`
	Priority int           `json:"priority"` // Lower = higher priority
}

// IntelResult contains the result of a threat intelligence query.
type IntelResult struct {
	Source      SourceType  `json:"source"`
	QueryType   QueryType   `json:"query_type"`
	QueryValue  string      `json:"query_value"`
	Found       bool        `json:"found"`
	Malicious   bool        `json:"malicious"`
	Score       float64     `json:"score"` // 0.0 to 1.0
	Family      string      `json:"family,omitempty"`
	Tags        []string    `json:"tags"`
	FirstSeen   time.Time   `json:"first_seen,omitempty"`
	LastSeen    time.Time   `json:"last_seen,omitempty"`
	ReportURL   string      `json:"report_url,omitempty"`
	Detections  int         `json:"detections"`
	Total       int         `json:"total"`
	RawData     interface{} `json:"raw_data,omitempty"`
	Error       string      `json:"error,omitempty"`
	QueryTime   time.Duration `json:"query_time"`
}

// AggregatedIntel contains aggregated results from multiple sources.
type AggregatedIntel struct {
	QueryType   QueryType     `json:"query_type"`
	QueryValue  string        `json:"query_value"`
	Results     []IntelResult `json:"results"`
	Consensus   float64       `json:"consensus"` // 0.0 to 1.0
	Verdict     string        `json:"verdict"`   // "malicious", "suspicious", "clean", "unknown"
	Families    []string      `json:"families"`
	Tags        []string      `json:"tags"`
	TopSource   SourceType    `json:"top_source"`
	QueryCount  int           `json:"query_count"`
	ErrorCount  int           `json:"error_count"`
}

// ThreatFeed represents a threat intelligence feed entry.
type ThreatFeed struct {
	ID          string    `json:"id"`
	Type        QueryType `json:"type"`
	Value       string    `json:"value"`
	Family      string    `json:"family"`
	Tags        []string  `json:"tags"`
	Severity    string    `json:"severity"`
	Description string    `json:"description"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	Source      string    `json:"source"`
	Confidence  float64   `json:"confidence"`
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

// Client is the threat intelligence client.
type Client struct {
	configs    []SourceConfig
	httpClient *http.Client
	cache      *IntelCache
	mu         sync.RWMutex
}

// IntelCache caches intelligence results.
type IntelCache struct {
	mu      sync.RWMutex
	entries map[string]*cacheEntry
	ttl     time.Duration
}

type cacheEntry struct {
	result    *IntelResult
	expiresAt time.Time
}

// NewClient creates a new threat intelligence client.
func NewClient(configs []SourceConfig) *Client {
	return &Client{
		configs: configs,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
		cache: &IntelCache{
			entries: make(map[string]*cacheEntry),
			ttl:     15 * time.Minute,
		},
	}
}

// Query queries all enabled sources for the given value.
func (c *Client) Query(ctx context.Context, queryType QueryType, value string) *AggregatedIntel {
	agg := &AggregatedIntel{
		QueryType:  queryType,
		QueryValue: value,
	}

	var wg sync.WaitGroup
	resultsCh := make(chan IntelResult, len(c.configs))

	// Query all enabled sources in parallel
	for _, cfg := range c.configs {
		if !cfg.Enabled {
			continue
		}
		wg.Add(1)
		go func(cfg SourceConfig) {
			defer wg.Done()

			// Check cache first
			cacheKey := fmt.Sprintf("%s:%s:%s", cfg.Type, queryType, value)
			if cached := c.cache.get(cacheKey); cached != nil {
				resultsCh <- *cached
				return
			}

			// Query the source
			start := time.Now()
			result := c.querySource(ctx, cfg, queryType, value)
			result.QueryTime = time.Since(start)

			// Cache the result
			c.cache.set(cacheKey, &result)

			resultsCh <- result
		}(cfg)
	}

	// Wait for all queries to complete
	go func() {
		wg.Wait()
		close(resultsCh)
	}()

	// Collect results
	for result := range resultsCh {
		agg.Results = append(agg.Results, result)
		agg.QueryCount++
		if result.Error != "" {
			agg.ErrorCount++
		}
	}

	// Aggregate results
	c.aggregate(agg)

	return agg
}

// querySource queries a single source.
func (c *Client) querySource(ctx context.Context, cfg SourceConfig, queryType QueryType, value string) IntelResult {
	result := IntelResult{
		Source:     cfg.Type,
		QueryType:  queryType,
		QueryValue: value,
	}

	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 15 * time.Second
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	switch cfg.Type {
	case SourceVirusTotal:
		return c.queryVirusTotal(ctx, cfg, queryType, value)
	case SourceAbuseIPDB:
		return c.queryAbuseIPDB(ctx, cfg, value)
	case SourceURLhaus:
		return c.queryURLhaus(ctx, cfg, queryType, value)
	case SourceMalwareBazaar:
		return c.queryMalwareBazaar(ctx, cfg, value)
	case SourceLocal:
		return c.queryLocal(ctx, cfg, queryType, value)
	default:
		result.Error = fmt.Sprintf("unsupported source: %s", cfg.Type)
		return result
	}
}

// queryVirusTotal queries VirusTotal API.
func (c *Client) queryVirusTotal(ctx context.Context, cfg SourceConfig, queryType QueryType, value string) IntelResult {
	result := IntelResult{
		Source:     SourceVirusTotal,
		QueryType:  queryType,
		QueryValue: value,
	}

	var endpoint string
	switch queryType {
	case QueryHash:
		endpoint = fmt.Sprintf("%s/api/v3/files/%s", cfg.BaseURL, value)
	case QueryIP:
		endpoint = fmt.Sprintf("%s/api/v3/ip_addresses/%s", cfg.BaseURL, value)
	case QueryDomain:
		endpoint = fmt.Sprintf("%s/api/v3/domains/%s", cfg.BaseURL, value)
	case QueryURL:
		// VT requires base64(url) for URL queries
		endpoint = fmt.Sprintf("%s/api/v3/urls/%s", cfg.BaseURL, value)
	default:
		result.Error = "unsupported query type"
		return result
	}

	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	req.Header.Set("x-apikey", cfg.APIKey)
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer resp.Body.Close()

	if resp.StatusCode == 404 {
		result.Found = false
		return result
	}

	if resp.StatusCode != 200 {
		result.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return result
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // 1MB limit
	if err != nil {
		result.Error = err.Error()
		return result
	}

	var vtResp struct {
		Data struct {
			Attributes struct {
				Malicious  int      `json:"malicious"`
				Suspicious int      `json:"suspicious"`
				Harmless   int      `json:"harmless"`
				Undetected int      `json:"undetected"`
				Meaningless int     `json:"meaningless"`
				LastAnalysisDate int64 `json:"last_analysis_date"`
				PopularityRanks map[string]struct {
					Rank int `json:"rank"`
				} `json:"popularity_ranks"`
				Categories map[string]string `json:"categories"`
				Tags       []string          `json:"tags"`
			} `json:"attributes"`
		} `json:"data"`
	}

	if err := json.Unmarshal(body, &vtResp); err != nil {
		result.Error = err.Error()
		return result
	}

	attrs := vtResp.Data.Attributes
	total := attrs.Malicious + attrs.Suspicious + attrs.Harmless + attrs.Undetected + attrs.Meaningless
	if total > 0 {
		result.Detections = attrs.Malicious
		result.Total = total
		result.Score = float64(attrs.Malicious) / float64(total)
		result.Malicious = result.Score > 0.3
		result.Found = true
		result.Tags = attrs.Tags
		result.ReportURL = fmt.Sprintf("https://www.virustotal.com/gui/search/%s", value)
	}

	return result
}

// queryAbuseIPDB queries AbuseIPDB for IP reputation.
func (c *Client) queryAbuseIPDB(ctx context.Context, cfg SourceConfig, ip string) IntelResult {
	result := IntelResult{
		Source:     SourceAbuseIPDB,
		QueryType:  QueryIP,
		QueryValue: ip,
	}

	// Validate IP
	if net.ParseIP(ip) == nil {
		result.Error = "invalid IP address"
		return result
	}

	endpoint := fmt.Sprintf("%s/api/v2/check?ipAddress=%s&maxAgeInDays=90", cfg.BaseURL, ip)
	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	req.Header.Set("Key", cfg.APIKey)
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		result.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return result
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		result.Error = err.Error()
		return result
	}

	var abuseResp struct {
		Data struct {
			IPAddress            string `json:"ipAddress"`
			IsPublic             bool   `json:"isPublic"`
			AbuseConfidenceScore int    `json:"abuseConfidenceScore"`
			TotalReports         int    `json:"totalReports"`
			NumDistinctUsers     int    `json:"numDistinctUsers"`
			LastReportedAt       string `json:"lastReportedAt"`
			Reports              []struct {
				ReportedAt  string   `json:"reportedAt"`
				Comment     string   `json:"comment"`
				Categories  []int    `json:"categories"`
				ReporterID  int      `json:"reporterId"`
				ReporterCountry string `json:"reporterCountry"`
			} `json:"reports"`
		} `json:"data"`
	}

	if err := json.Unmarshal(body, &abuseResp); err != nil {
		result.Error = err.Error()
		return result
	}

	data := abuseResp.Data
	result.Found = true
	result.Score = float64(data.AbuseConfidenceScore) / 100.0
	result.Malicious = data.AbuseConfidenceScore > 50
	result.Detections = data.TotalReports
	result.Total = data.NumDistinctUsers
	result.ReportURL = fmt.Sprintf("https://www.abuseipdb.com/check/%s", ip)

	return result
}

// queryURLhaus queries URLhaus for malicious URLs.
func (c *Client) queryURLhaus(ctx context.Context, cfg SourceConfig, queryType QueryType, value string) IntelResult {
	result := IntelResult{
		Source:     SourceURLhaus,
		QueryType:  queryType,
		QueryValue: value,
	}

	var endpoint string
	var payload string

	switch queryType {
	case QueryURL:
		endpoint = cfg.BaseURL + "/api/"
		payload = fmt.Sprintf(`{"query":"get_info","url":"%s"}`, value)
	case QueryHash:
		endpoint = cfg.BaseURL + "/api/"
		payload = fmt.Sprintf(`{"query":"get_info","hash":"%s"}`, value)
	default:
		result.Error = "unsupported query type for URLhaus"
		return result
	}

	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader(payload))
	if err != nil {
		result.Error = err.Error()
		return result
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		result.Error = err.Error()
		return result
	}

	var uhResp struct {
		QueryStatus string `json:"query_status"`
		URLStatus   string `json:"url_status"`
		Threat      string `json:"threat"`
		Tags        []string `json:"tags"`
		Reporter    string `json:"reporter"`
		DateAdded   string `json:"date_added"`
	}

	if err := json.Unmarshal(body, &uhResp); err != nil {
		result.Error = err.Error()
		return result
	}

	if uhResp.QueryStatus == "ok" {
		result.Found = true
		result.Malicious = uhResp.URLStatus == "online" || uhResp.URLStatus == "offline"
		result.Score = 0.9
		result.Family = uhResp.Threat
		result.Tags = uhResp.Tags
	}

	return result
}

// queryMalwareBazaar queries MalwareBazaar for file hashes.
func (c *Client) queryMalwareBazaar(ctx context.Context, cfg SourceConfig, hash string) IntelResult {
	result := IntelResult{
		Source:     SourceMalwareBazaar,
		QueryType:  QueryHash,
		QueryValue: hash,
	}

	endpoint := cfg.BaseURL + "/api/"
	payload := fmt.Sprintf(`{"query":"get_info","hash":"%s"}`, hash)

	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader(payload))
	if err != nil {
		result.Error = err.Error()
		return result
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		result.Error = err.Error()
		return result
	}

	var mbResp struct {
		QueryStatus string `json:"query_status"`
		Data        []struct {
			FileName   string   `json:"file_name"`
			FileSize   int64    `json:"file_size"`
			FileType   string   `json:"file_type"`
			SHA256Hash string   `json:"sha256_hash"`
			Tags       []string `json:"tags"`
			Signature  string   `json:"signature"`
			Intelligence struct {
				Ranking int `json:"ranking"`
			} `json:"intelligence"`
		} `json:"data"`
	}

	if err := json.Unmarshal(body, &mbResp); err != nil {
		result.Error = err.Error()
		return result
	}

	if mbResp.QueryStatus == "ok" && len(mbResp.Data) > 0 {
		d := mbResp.Data[0]
		result.Found = true
		result.Malicious = true
		result.Score = 0.95
		result.Family = d.Signature
		result.Tags = d.Tags
	}

	return result
}

// queryLocal queries the local threat database.
func (c *Client) queryLocal(ctx context.Context, cfg SourceConfig, queryType QueryType, value string) IntelResult {
	result := IntelResult{
		Source:     SourceLocal,
		QueryType:  queryType,
		QueryValue: value,
	}

	// This would query a local database of known threats
	// For now, return not found
	result.Found = false
	return result
}

// aggregate aggregates results from multiple sources.
func (c *Client) aggregate(agg *AggregatedIntel) {
	if len(agg.Results) == 0 {
		agg.Verdict = "unknown"
		return
	}

	var totalScore float64
	var validResults int
	familyCounts := make(map[string]int)
	tagCounts := make(map[string]int)

	for _, r := range agg.Results {
		if r.Error != "" {
			continue
		}
		if !r.Found {
			continue
		}

		validResults++
		totalScore += r.Score

		if r.Family != "" {
			familyCounts[r.Family]++
		}
		for _, tag := range r.Tags {
			tagCounts[tag]++
		}
	}

	if validResults > 0 {
		agg.Consensus = totalScore / float64(validResults)
	}

	// Determine verdict based on consensus
	switch {
	case agg.Consensus > 0.7:
		agg.Verdict = "malicious"
	case agg.Consensus > 0.3:
		agg.Verdict = "suspicious"
	case agg.Consensus > 0:
		agg.Verdict = "clean"
	default:
		agg.Verdict = "unknown"
	}

	// Find most common family
	maxCount := 0
	for family, count := range familyCounts {
		if count > maxCount {
			maxCount = count
			agg.Families = []string{family}
		} else if count == maxCount {
			agg.Families = append(agg.Families, family)
		}
	}

	// Collect top tags
	for tag := range tagCounts {
		agg.Tags = append(agg.Tags, tag)
	}

	// Find top source (first source with highest score)
	var topScore float64
	for _, r := range agg.Results {
		if r.Score > topScore {
			topScore = r.Score
			agg.TopSource = r.Source
		}
	}
}

// Cache methods

func (c *IntelCache) get(key string) *IntelResult {
	c.mu.RLock()
	defer c.mu.RUnlock()

	entry, ok := c.entries[key]
	if !ok {
		return nil
	}
	if time.Now().After(entry.expiresAt) {
		return nil
	}
	return entry.result
}

func (c *IntelCache) set(key string, result *IntelResult) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.entries[key] = &cacheEntry{
		result:    result,
		expiresAt: time.Now().Add(c.ttl),
	}
}

// HashFile computes SHA256 hash of a file.
func HashFile(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// Ensure imports are used
var _ = net.ParseIP
