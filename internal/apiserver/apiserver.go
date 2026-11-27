// Package apiserver provides the HTTP/REST API server for EagleSandbox.
//
// It exposes endpoints for submitting samples, querying analysis results,
// managing the sandbox environment, and integrating with external tools.
package apiserver

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// Server configuration
// ---------------------------------------------------------------------------

// Config configures the API server.
type Config struct {
	Addr         string        `json:"addr"`
	Port         int           `json:"port"`
	APIKey       string        `json:"api_key"`
	MaxUploadMB  int           `json:"max_upload_mb"`
	ReadTimeout  time.Duration `json:"read_timeout"`
	WriteTimeout time.Duration `json:"write_timeout"`
	IdleTimeout  time.Duration `json:"idle_timeout"`
	CORSOrigins  []string      `json:"cors_origins"`
	EnableAuth   bool          `json:"enable_auth"`
	EnableCORS   bool          `json:"enable_cors"`
	TLSCertFile  string        `json:"tls_cert_file"`
	TLSKeyFile   string        `json:"tls_key_file"`
}

// DefaultConfig returns default server configuration.
func DefaultConfig() Config {
	return Config{
		Addr:         "0.0.0.0",
		Port:         8080,
		MaxUploadMB:  256,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 120 * time.Second,
		IdleTimeout:  120 * time.Second,
		CORSOrigins:  []string{"*"},
		EnableAuth:   true,
		EnableCORS:   true,
	}
}

// ---------------------------------------------------------------------------
// API server
// ---------------------------------------------------------------------------

// Server is the API server.
type Server struct {
	config     Config
	httpServer *http.Server
	mux        *http.ServeMux
	mu         sync.RWMutex

	// Dependencies
	orchestrator OrchestratorInterface
	stats        ServerStats

	// Rate limiting
	rateLimiter *RateLimiter
}

// OrchestratorInterface defines the orchestrator methods used by the API.
type OrchestratorInterface interface {
	SubmitSample(ctx context.Context, req *SubmitRequest) (*SubmitResponse, error)
	GetAnalysis(ctx context.Context, id string) (*AnalysisResult, error)
	ListAnalyses(ctx context.Context, filter *ListFilter) ([]*AnalysisResult, error)
	CancelAnalysis(ctx context.Context, id string) error
	GetStatus(ctx context.Context) (*StatusResponse, error)
}

// ServerStats contains server statistics.
type ServerStats struct {
	TotalRequests   uint64    `json:"total_requests"`
	ActiveRequests  int64     `json:"active_requests"`
	TotalUploads    uint64    `json:"total_uploads"`
	TotalBytes      uint64    `json:"total_bytes"`
	Errors          uint64    `json:"errors"`
	StartTime       time.Time `json:"start_time"`
	LastRequestTime time.Time `json:"last_request_time"`
}

// RateLimiter implements a simple token bucket rate limiter.
type RateLimiter struct {
	mu       sync.Mutex
	tokens   map[string]*bucket
	rate     float64 // tokens per second
	maxBurst int
}

type bucket struct {
	tokens    float64
	lastCheck time.Time
}

// NewRateLimiter creates a new rate limiter.
func NewRateLimiter(rate float64, maxBurst int) *RateLimiter {
	return &RateLimiter{
		tokens:   make(map[string]*bucket),
		rate:     rate,
		maxBurst: maxBurst,
	}
}

// Allow checks if a request from the given key is allowed.
func (rl *RateLimiter) Allow(key string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	b, ok := rl.tokens[key]
	if !ok {
		b = &bucket{tokens: float64(rl.maxBurst), lastCheck: now}
		rl.tokens[key] = b
	}

	// Add tokens based on elapsed time
	elapsed := now.Sub(b.lastCheck).Seconds()
	b.tokens += elapsed * rl.rate
	if b.tokens > float64(rl.maxBurst) {
		b.tokens = float64(rl.maxBurst)
	}
	b.lastCheck = now

	if b.tokens < 1 {
		return false
	}

	b.tokens--
	return true
}

// ---------------------------------------------------------------------------
// Request/Response types
// ---------------------------------------------------------------------------

// SubmitRequest is the request to submit a sample for analysis.
type SubmitRequest struct {
	Filename    string            `json:"filename"`
	FileSize    int64             `json:"file_size"`
	SHA256      string            `json:"sha256"`
	Tags        []string          `json:"tags"`
	Options     AnalysisOptions   `json:"options"`
	Priority    int               `json:"priority"`
	CallbackURL string            `json:"callback_url,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// AnalysisOptions configures analysis behavior.
type AnalysisOptions struct {
	Timeout      int  `json:"timeout"`       // seconds
	MemoryLimit  int  `json:"memory_limit"`  // MB
	NetworkAccess bool `json:"network_access"`
	EnableSpoof  bool `json:"enable_spoof"`
	EnableContain bool `json:"enable_contain"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
}

// SubmitResponse is the response after submitting a sample.
type SubmitResponse struct {
	ID        string `json:"id"`
	Status    string `json:"status"`
	Message   string `json:"message"`
	CreatedAt string `json:"created_at"`
}

// AnalysisResult contains the analysis results.
type AnalysisResult struct {
	ID          string                 `json:"id"`
	Status      string                 `json:"status"`
	Sample      SampleInfo             `json:"sample"`
	Verdict     string                 `json:"verdict"`
	Score       float64                `json:"score"`
	Confidence  float64                `json:"confidence"`
	Duration    string                 `json:"duration"`
	CreatedAt   string                 `json:"created_at"`
	CompletedAt string                 `json:"completed_at,omitempty"`
	Findings    map[string]interface{} `json:"findings,omitempty"`
	Error       string                 `json:"error,omitempty"`
}

// SampleInfo contains sample metadata.
type SampleInfo struct {
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	MD5    string `json:"md5"`
	Type   string `json:"type"`
}

// ListFilter filters analysis results.
type ListFilter struct {
	Status   string `json:"status"`
	Verdict  string `json:"verdict"`
	Limit    int    `json:"limit"`
	Offset   int    `json:"offset"`
	SortBy   string `json:"sort_by"`
	SortDesc bool   `json:"sort_desc"`
}

// StatusResponse contains server status.
type StatusResponse struct {
	Status    string            `json:"status"`
	Version   string            `json:"version"`
	Uptime    string            `json:"uptime"`
	QueueSize int               `json:"queue_size"`
	Active    int               `json:"active_analyses"`
	Completed int               `json:"completed_analyses"`
	Stats     ServerStats       `json:"stats"`
	Config    map[string]interface{} `json:"config"`
}

// APIResponse is a generic API response.
type APIResponse struct {
	Status  string      `json:"status"`
	Message string      `json:"message,omitempty"`
	Data    interface{} `json:"data,omitempty"`
	Error   string      `json:"error,omitempty"`
}

// ---------------------------------------------------------------------------
// Server implementation
// ---------------------------------------------------------------------------

// NewServer creates a new API server.
func NewServer(config Config, orch OrchestratorInterface) *Server {
	s := &Server{
		config:       config,
		mux:          http.NewServeMux(),
		orchestrator: orch,
		rateLimiter:  NewRateLimiter(10, 50), // 10 req/s, burst 50
		stats:        ServerStats{StartTime: time.Now()},
	}

	s.setupRoutes()
	return s
}

// setupRoutes registers all API routes.
func (s *Server) setupRoutes() {
	// Health and status
	s.mux.HandleFunc("/api/v1/health", s.handleHealth)
	s.mux.HandleFunc("/api/v1/status", s.withAuth(s.handleStatus))

	// Sample submission and analysis
	s.mux.HandleFunc("/api/v1/samples/submit", s.withAuth(s.handleSubmit))
	s.mux.HandleFunc("/api/v1/samples/", s.withAuth(s.handleSampleQuery))
	s.mux.HandleFunc("/api/v1/analyses", s.withAuth(s.handleListAnalyses))
	s.mux.HandleFunc("/api/v1/analyses/", s.withAuth(s.handleAnalysisQuery))

	// Management
	s.mux.HandleFunc("/api/v1/admin/cancel/", s.withAuth(s.handleCancel))
	s.mux.HandleFunc("/api/v1/admin/stats", s.withAuth(s.handleAdminStats))

	// Version
	s.mux.HandleFunc("/api/v1/version", s.handleVersion)
}

// Start starts the API server.
func (s *Server) Start(ctx context.Context) error {
	addr := fmt.Sprintf("%s:%d", s.config.Addr, s.config.Port)

	s.httpServer = &http.Server{
		Addr:         addr,
		Handler:      s.middleware(s.mux),
		ReadTimeout:  s.config.ReadTimeout,
		WriteTimeout: s.config.WriteTimeout,
		IdleTimeout:  s.config.IdleTimeout,
	}

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", addr, err)
	}

	// Graceful shutdown
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		s.httpServer.Shutdown(shutdownCtx)
	}()

	if s.config.TLSCertFile != "" && s.config.TLSKeyFile != "" {
		return s.httpServer.ServeTLS(listener, s.config.TLSCertFile, s.config.TLSKeyFile)
	}

	return s.httpServer.Serve(listener)
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------

func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.stats.TotalRequests++
		s.stats.LastRequestTime = time.Now()

		// CORS
		if s.config.EnableCORS {
			w.Header().Set("Access-Control-Allow-Origin", strings.Join(s.config.CORSOrigins, ","))
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-API-Key")
			if r.Method == "OPTIONS" {
				w.WriteHeader(http.StatusOK)
				return
			}
		}

		// Rate limiting
		clientIP := getClientIP(r)
		if !s.rateLimiter.Allow(clientIP) {
			s.writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}

		// Request logging
		start := time.Now()
		wrapped := &responseWriter{ResponseWriter: w, statusCode: 200}
		next.ServeHTTP(wrapped, r)
		duration := time.Since(start)

		_ = duration // Could log request details
	})
}

func (s *Server) withAuth(handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.config.EnableAuth {
			handler(w, r)
			return
		}

		// Check API key
		apiKey := r.Header.Get("X-API-Key")
		if apiKey == "" {
			apiKey = r.URL.Query().Get("api_key")
		}

		if apiKey == "" || subtle.ConstantTimeCompare([]byte(apiKey), []byte(s.config.APIKey)) != 1 {
			s.writeError(w, http.StatusUnauthorized, "invalid or missing API key")
			return
		}

		handler(w, r)
	}
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusOK, APIResponse{
		Status:  "ok",
		Message: "EagleSandbox API server is running",
	})
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusOK, map[string]interface{}{
		"version":    "3.0.0",
		"api_version": "v1",
		"build":      "2024.1",
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if s.orchestrator == nil {
		s.writeJSON(w, http.StatusOK, StatusResponse{
			Status:  "running",
			Version: "3.0.0",
		})
		return
	}

	status, err := s.orchestrator.GetStatus(r.Context())
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.writeJSON(w, http.StatusOK, status)
}

func (s *Server) handleSubmit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	// Limit upload size
	maxSize := int64(s.config.MaxUploadMB) * 1024 * 1024
	r.Body = http.MaxBytesReader(w, r.Body, maxSize)

	// Parse multipart form
	if err := r.ParseMultipartForm(int64(s.config.MaxUploadMB) * 1024 * 1024); err != nil {
		s.writeError(w, http.StatusBadRequest, "failed to parse upload: "+err.Error())
		return
	}

	// Get file
	file, header, err := r.FormFile("file")
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "missing file field")
		return
	}
	defer file.Close()

	// Read file data
	data, err := io.ReadAll(file)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "failed to read file")
		return
	}

	// Parse options
	options := AnalysisOptions{
		Timeout:       120,
		MemoryLimit:   512,
		NetworkAccess: false,
		EnableSpoof:   true,
		EnableContain: true,
		OS:            "windows",
		Arch:          "x86",
	}
	if optStr := r.FormValue("options"); optStr != "" {
		json.Unmarshal([]byte(optStr), &options)
	}

	// Parse tags
	var tags []string
	if tagStr := r.FormValue("tags"); tagStr != "" {
		tags = strings.Split(tagStr, ",")
		for i := range tags {
			tags[i] = strings.TrimSpace(tags[i])
		}
	}

	// Build request
	req := &SubmitRequest{
		Filename: header.Filename,
		FileSize: int64(len(data)),
		Tags:     tags,
		Options:  options,
		Priority: 0,
	}
	if prioStr := r.FormValue("priority"); prioStr != "" {
		req.Priority, _ = strconv.Atoi(prioStr)
	}
	req.CallbackURL = r.FormValue("callback_url")

	// Submit to orchestrator
	if s.orchestrator == nil {
		s.writeJSON(w, http.StatusOK, SubmitResponse{
			ID:        "demo-" + fmt.Sprintf("%d", time.Now().UnixNano()),
			Status:    "queued",
			Message:   "Sample submitted (demo mode)",
			CreatedAt: time.Now().Format(time.RFC3339),
		})
		return
	}

	resp, err := s.orchestrator.SubmitSample(r.Context(), req)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.stats.TotalUploads++
	s.stats.TotalBytes += uint64(len(data))

	s.writeJSON(w, http.StatusAccepted, resp)
}

func (s *Server) handleSampleQuery(w http.ResponseWriter, r *http.Request) {
	// Extract sample ID from path
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/samples/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		s.writeError(w, http.StatusBadRequest, "missing sample ID")
		return
	}

	sampleID := parts[0]

	// If there's a sub-path, handle it
	if len(parts) > 1 {
		switch parts[1] {
		case "download":
			s.handleSampleDownload(w, r, sampleID)
			return
		case "pcap":
			s.handleSamplePCAP(w, r, sampleID)
			return
		default:
			s.writeError(w, http.StatusNotFound, "unknown sub-resource")
			return
		}
	}

	// Get analysis for this sample
	if s.orchestrator == nil {
		s.writeJSON(w, http.StatusOK, AnalysisResult{
			ID:      sampleID,
			Status:  "not_found",
			Verdict: "unknown",
		})
		return
	}

	result, err := s.orchestrator.GetAnalysis(r.Context(), sampleID)
	if err != nil {
		s.writeError(w, http.StatusNotFound, "sample not found")
		return
	}

	s.writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleListAnalyses(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	filter := &ListFilter{
		Status: r.URL.Query().Get("status"),
		Limit:  50,
		Offset: 0,
	}

	if limitStr := r.URL.Query().Get("limit"); limitStr != "" {
		filter.Limit, _ = strconv.Atoi(limitStr)
	}
	if offsetStr := r.URL.Query().Get("offset"); offsetStr != "" {
		filter.Offset, _ = strconv.Atoi(offsetStr)
	}

	if s.orchestrator == nil {
		s.writeJSON(w, http.StatusOK, []*AnalysisResult{})
		return
	}

	results, err := s.orchestrator.ListAnalyses(r.Context(), filter)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.writeJSON(w, http.StatusOK, results)
}

func (s *Server) handleAnalysisQuery(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/analyses/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		s.writeError(w, http.StatusBadRequest, "missing analysis ID")
		return
	}

	analysisID := parts[0]

	if s.orchestrator == nil {
		s.writeJSON(w, http.StatusOK, AnalysisResult{
			ID:     analysisID,
			Status: "not_found",
		})
		return
	}

	result, err := s.orchestrator.GetAnalysis(r.Context(), analysisID)
	if err != nil {
		s.writeError(w, http.StatusNotFound, "analysis not found")
		return
	}

	s.writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	analysisID := strings.TrimPrefix(r.URL.Path, "/api/v1/admin/cancel/")
	if analysisID == "" {
		s.writeError(w, http.StatusBadRequest, "missing analysis ID")
		return
	}

	if s.orchestrator == nil {
		s.writeJSON(w, http.StatusOK, APIResponse{Status: "ok", Message: "cancelled (demo)"})
		return
	}

	if err := s.orchestrator.CancelAnalysis(r.Context(), analysisID); err != nil {
		s.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.writeJSON(w, http.StatusOK, APIResponse{Status: "ok", Message: "analysis cancelled"})
}

func (s *Server) handleAdminStats(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusOK, s.stats)
}

func (s *Server) handleSampleDownload(w http.ResponseWriter, r *http.Request, sampleID string) {
	// In a real implementation, this would serve the sample file
	s.writeError(w, http.StatusNotFound, "sample file not available")
}

func (s *Server) handleSamplePCAP(w http.ResponseWriter, r *http.Request, sampleID string) {
	// In a real implementation, this would serve the PCAP file
	s.writeError(w, http.StatusNotFound, "PCAP file not available")
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func (s *Server) writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

func (s *Server) writeError(w http.ResponseWriter, status int, message string) {
	s.writeJSON(w, status, APIResponse{
		Status: "error",
		Error:  message,
	})
	s.stats.Errors++
}

func getClientIP(r *http.Request) string {
	// Check X-Forwarded-For header
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		return strings.TrimSpace(parts[0])
	}
	// Check X-Real-IP header
	if xri := r.Header.Get("X-Real-IP"); xri != "" {
		return xri
	}
	// Fall back to remote address
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	return host
}

// responseWriter wraps http.ResponseWriter to capture status code.
type responseWriter struct {
	http.ResponseWriter
	statusCode int
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}

// Ensure imports are used
var _ = os.MkdirAll
var _ = filepath.Join
