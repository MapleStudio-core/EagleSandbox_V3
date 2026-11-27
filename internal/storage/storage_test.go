package storage

import (
	"errors"
	"reflect"
	"testing"

	"github.com/eaglesandbox/eaglesandbox/internal/proto"
)

var _ Store = (*FileStore)(nil) // compile-time interface conformance

func sampleReport(taskID string) *proto.AgentReport {
	return &proto.AgentReport{
		TaskID:     taskID,
		AgentID:    "agent-1",
		Hostname:   "DESKTOP-TEST",
		OSVersion:  "Windows 10",
		StartedAt:  1000,
		FinishedAt: 2000,
		Events: []proto.BehaviorEvent{
			{Seq: 1, Timestamp: 1100, Category: proto.CatProcess, API: "CreateProcessW", PID: 10, PPID: 4,
				ProcessName: "a.exe", Action: "create", Target: "b.exe", Technique: "T1059.003", Success: true,
				Stack: []string{"frame1", "frame2"}},
			{Seq: 2, Timestamp: 1200, Category: proto.CatNetwork, API: "WinHttpSendRequest", PID: 10, Target: "10.0.0.1"},
		},
		Artifacts: []proto.Artifact{{Kind: "dropped_file", Name: "x.bin", SHA256: "abc", Size: 42, Path: "raw/x.bin"}},
	}
}

func TestFileStoreRawRoundTrip(t *testing.T) {
	root := t.TempDir()
	store, err := NewFileStore(root)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	in := sampleReport("task-rt")
	if err := store.SaveRaw("task-rt", in); err != nil {
		t.Fatalf("SaveRaw: %v", err)
	}
	out, err := store.GetRaw("task-rt")
	if err != nil {
		t.Fatalf("GetRaw: %v", err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Errorf("raw round trip mismatch:\nin  %+v\nout %+v", in, out)
	}
}

func TestFileStoreResultRoundTrip(t *testing.T) {
	root := t.TempDir()
	store, _ := NewFileStore(root)
	doc := []byte(`{"task_id":"task-1","verdict":"high"}`)
	if err := store.SaveResult("task-1", doc); err != nil {
		t.Fatalf("SaveResult: %v", err)
	}
	got, err := store.GetResult("task-1")
	if err != nil {
		t.Fatalf("GetResult: %v", err)
	}
	if !reflect.DeepEqual(got, doc) {
		t.Errorf("result round trip: got %s, want %s", got, doc)
	}
}

func TestFileStoreNotFound(t *testing.T) {
	root := t.TempDir()
	store, _ := NewFileStore(root)
	tests := []struct {
		name string
		call func() error
	}{
		{"GetRaw missing", func() error { _, err := store.GetRaw("nope"); return err }},
		{"GetResult missing", func() error { _, err := store.GetResult("nope"); return err }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.call()
			if !errors.Is(err, ErrNotFound) {
				t.Errorf("err = %v, want ErrNotFound", err)
			}
		})
	}
}

func TestFileStoreListRaw(t *testing.T) {
	root := t.TempDir()
	store, _ := NewFileStore(root)
	ids := []string{"task-b", "task-a", "task-c"}
	for _, id := range ids {
		if err := store.SaveRaw(id, sampleReport(id)); err != nil {
			t.Fatalf("SaveRaw %s: %v", id, err)
		}
	}
	got, err := store.ListRaw()
	if err != nil {
		t.Fatalf("ListRaw: %v", err)
	}
	want := []string{"task-c", "task-b", "task-a"} // newest-first == reverse lexicographic here
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ListRaw = %v, want %v", got, want)
	}
}

func TestFileStoreOverwrite(t *testing.T) {
	root := t.TempDir()
	store, _ := NewFileStore(root)
	if err := store.SaveRaw("task-x", sampleReport("task-x")); err != nil {
		t.Fatal(err)
	}
	updated := sampleReport("task-x")
	updated.Hostname = "DESKTOP-CHANGED"
	if err := store.SaveRaw("task-x", updated); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetRaw("task-x")
	if err != nil {
		t.Fatal(err)
	}
	if got.Hostname != "DESKTOP-CHANGED" {
		t.Errorf("overwrite did not persist: %+v", got)
	}
}

func TestNewFileStoreIdempotent(t *testing.T) {
	root := t.TempDir()
	s1, err := NewFileStore(root)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := NewFileStore(root)
	if err != nil {
		t.Fatalf("second NewFileStore: %v", err)
	}
	if err := s1.SaveRaw("t", sampleReport("t")); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.GetRaw("t"); err != nil {
		t.Errorf("stores over the same root do not share state: %v", err)
	}
}
