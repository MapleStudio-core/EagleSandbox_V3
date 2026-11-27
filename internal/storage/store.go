// Package storage provides durable persistence for analysis inputs and
// results. The base implementation is a simple, dependency-free file store
// under a configurable root directory. It is intentionally small and
// concurrency-safe so it can be embedded in the orchestrator without external
// services.
package storage

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/eaglesandbox/eaglesandbox/internal/proto"
)

// ErrNotFound is returned when a requested record does not exist.
var ErrNotFound = fmt.Errorf("storage: record not found")

// Store is the persistence contract used by the orchestrator.
type Store interface {
	// SaveRaw persists the original agent report for a task.
	SaveRaw(taskID string, r *proto.AgentReport) error
	// GetRaw loads the original agent report for a task.
	GetRaw(taskID string) (*proto.AgentReport, error)
	// SaveResult persists a rendered analysis result document.
	SaveResult(taskID string, doc []byte) error
	// GetResult loads a rendered analysis result document.
	GetResult(taskID string) ([]byte, error)
	// ListRaw returns task ids that have a stored raw report, newest first.
	ListRaw() ([]string, error)
}

// FileStore is the default Store backed by the local filesystem.
type FileStore struct {
	root string
	mu   sync.RWMutex
}

// NewFileStore creates (if needed) the directory layout and returns a store.
func NewFileStore(root string) (*FileStore, error) {
	for _, d := range []string{"raw", "results"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			return nil, fmt.Errorf("storage: mkdir %s: %w", d, err)
		}
	}
	return &FileStore{root: root}, nil
}

func (f *FileStore) rawPath(taskID string) string {
	return filepath.Join(f.root, "raw", taskID+".json")
}
func (f *FileStore) resPath(taskID string) string {
	return filepath.Join(f.root, "results", taskID+".json")
}

// SaveRaw implements Store.
func (f *FileStore) SaveRaw(taskID string, r *proto.AgentReport) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Errorf("storage: marshal raw: %w", err)
	}
	return os.WriteFile(f.rawPath(taskID), data, 0o644)
}

// GetRaw implements Store.
func (f *FileStore) GetRaw(taskID string) (*proto.AgentReport, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	data, err := os.ReadFile(f.rawPath(taskID))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var r proto.AgentReport
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("storage: unmarshal raw: %w", err)
	}
	return &r, nil
}

// SaveResult implements Store.
func (f *FileStore) SaveResult(taskID string, doc []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return os.WriteFile(f.resPath(taskID), doc, 0o644)
}

// GetResult implements Store.
func (f *FileStore) GetResult(taskID string) ([]byte, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	data, err := os.ReadFile(f.resPath(taskID))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return data, nil
}

// ListRaw implements Store.
func (f *FileStore) ListRaw() ([]string, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	entries, err := os.ReadDir(filepath.Join(f.root, "raw"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	ids := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		ids = append(ids, e.Name()[:len(e.Name())-5])
	}
	sort.Sort(sort.Reverse(sort.StringSlice(ids)))
	return ids, nil
}
