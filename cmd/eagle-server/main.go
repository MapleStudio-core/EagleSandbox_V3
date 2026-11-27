// Command eagle-server is the EagleSandbox control plane. It exposes a small
// REST API used by the submission client and the guest-side monitoring agent.
//
// EagleSandbox is an independent, clean-room reimplementation of a behavioral
// malware-analysis sandbox, licensed under GPL-3.0.
package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/eaglesandbox/eaglesandbox/internal/containment"
	"github.com/eaglesandbox/eaglesandbox/internal/orchestrator"
	"github.com/eaglesandbox/eaglesandbox/internal/proto"
	"github.com/eaglesandbox/eaglesandbox/internal/report"
	"github.com/eaglesandbox/eaglesandbox/internal/storage"
)

// server wires the orchestrator and store behind an HTTP API.
type server struct {
	orch  *orchestrator.Orchestrator
	store storage.Store
}

func main() {
	addr := os.Getenv("EAGLE_LISTEN")
	if addr == "" {
		addr = ":8080"
	}
	dataDir := os.Getenv("EAGLE_DATA")
	if dataDir == "" {
		dataDir = "./eagle-data"
	}

	store, err := storage.NewFileStore(dataDir)
	if err != nil {
		log.Fatalf("eagle-server: storage init failed: %v", err)
	}
	orch := orchestrator.New(store)
	s := &server{orch: orch, store: store}

	// Containment self-check: surface isolation advisories at startup. The
	// analysis VM must be network-isolated and the control plane must not be
	// exposed on public interfaces; sample data is stored locally only.
	log.Printf("containment policy:\n%s", containment.DefaultPolicy().String())
	if warns := containment.Check(addr, dataDir); len(warns) > 0 {
		for _, w := range warns {
			log.Printf("containment advisory: %s", w)
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/tasks", s.handleTasks)
	mux.HandleFunc("/api/v1/tasks/", s.handleTaskByID)
	mux.HandleFunc("/api/v1/events", s.handleEvents)
	mux.HandleFunc("/api/v1/reports/", s.handleReports)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("/", s.handleIndex)

	// CORS so the optional web console can call the API from another origin.
	handler := cors(mux)

	log.Printf("EagleSandbox control plane listening on %s (data=%s)", addr, dataDir)
	if err := http.ListenAndServe(addr, handler); err != nil {
		log.Fatalf("eagle-server: %v", err)
	}
}

func (s *server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"service": "EagleSandbox control plane",
		"license": "GPL-3.0-or-later",
		"endpoints": []string{
			"POST /api/v1/tasks",
			"GET  /api/v1/tasks",
			"GET  /api/v1/tasks/{id}",
			"GET  /api/v1/tasks/{id}/profile",
			"POST /api/v1/events",
			"GET  /api/v1/reports/{id}",
			"GET  /api/v1/reports/{id}/raw",
			"GET  /api/v1/reports/{id}/html",
		},
	})
}

func (s *server) handleTasks(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var sub proto.TaskSubmission
	if err := decodeJSON(r, &sub); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	t, err := s.orch.Submit(sub)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, proto.SubmitResponse{TaskID: t.ID, Status: string(t.State)})
}

func (s *server) handleTaskByID(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/tasks/")
	if rest == "" {
		// list
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		tasks := s.orch.List()
		writeJSON(w, http.StatusOK, tasks)
		return
	}

	// Resource sub-path: /api/v1/tasks/{id}/profile
	if i := strings.Index(rest, "/"); i >= 0 {
		id := rest[:i]
		sub := rest[i+1:]
		switch sub {
		case "profile":
			if r.Method != http.MethodGet {
				writeError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			p, err := s.orch.Profile(id)
			if err != nil {
				writeError(w, http.StatusNotFound, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, proto.ProfileResponse{TaskID: id, Profile: *p})
		default:
			writeError(w, http.StatusNotFound, "unknown task sub-resource")
		}
		return
	}

	t, err := s.orch.Get(rest)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, t)
}

func (s *server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var rep proto.AgentReport
	if err := decodeJSON(r, &rep); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	result, err := s.orch.IngestReport(&rep)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id":   result.TaskID,
		"ioa_count": result.Summary.IOACount,
		"max_sev":   result.Summary.MaxSeverity,
	})
}

func (s *server) handleReports(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/reports/")
	raw := false
	html := false
	if strings.HasSuffix(path, "/raw") {
		raw = true
		path = strings.TrimSuffix(path, "/raw")
	}
	if strings.HasSuffix(path, "/html") {
		html = true
		path = strings.TrimSuffix(path, "/html")
	}
	if path == "" {
		writeError(w, http.StatusBadRequest, "missing report id")
		return
	}
	if html {
		// Self-contained HTML rendering of the stored analysis (inline CSS,
		// no external resources): safe to archive with the case file.
		data, err := s.store.GetResult(path)
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		var d report.Data
		if err := json.Unmarshal(data, &d); err != nil {
			writeError(w, http.StatusInternalServerError, "render: "+err.Error())
			return
		}
		page, err := report.RenderHTML(d)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "render: "+err.Error())
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(page)
		return
	}
	if raw {
		data, err := s.store.GetRaw(path)
		if err != nil {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, data)
		return
	}
	data, err := s.store.GetResult(path)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(data)
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func decodeJSON(r *http.Request, v any) error {
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(body, v)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("eagle-server: encode error: %v", err)
	}
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, proto.ErrorResponse{Error: msg})
}

func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
