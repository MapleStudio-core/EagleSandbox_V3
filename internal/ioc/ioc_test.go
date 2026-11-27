package ioc

import (
	"reflect"
	"strings"
	"testing"

	"github.com/eaglesandbox/eaglesandbox/internal/proto"
)

func netEv(seq int64, target, detail string) proto.BehaviorEvent {
	return proto.BehaviorEvent{Seq: seq, Category: proto.CatNetwork, API: "WinHttpSendRequest", Target: target, Detail: detail}
}

func TestExtractURLsDomainsIPv4(t *testing.T) {
	events := []proto.BehaviorEvent{
		netEv(1, "http://evil-c2.example/beacon?id=7", ""),
		netEv(2, "203.0.113.7", "https://drop.zone/a.exe"),
		netEv(3, "https://evil-c2.example/beacon?id=7", "trailing comma test (https://paren.example/x),"),
		netEv(4, "ftp://files.example/pub", ""),
		{Seq: 5, Category: proto.CatFile, Target: `C:\drop\report.exe`, Detail: "10.1.2.3 mentioned in a file event"},
	}
	got := Extract(events, nil)

	wantURLs := []string{
		"ftp://files.example/pub",
		"http://evil-c2.example/beacon?id=7",
		"https://drop.zone/a.exe",
		"https://evil-c2.example/beacon?id=7",
		"https://paren.example/x",
	}
	if !reflect.DeepEqual(got.URLs, wantURLs) {
		t.Errorf("URLs = %v, want %v", got.URLs, wantURLs)
	}
	wantDomains := []string{"drop.zone", "evil-c2.example", "files.example", "paren.example"}
	if !reflect.DeepEqual(got.Domains, wantDomains) {
		t.Errorf("Domains = %v, want %v", got.Domains, wantDomains)
	}
	wantIPs := []string{"203.0.113.7"}
	if !reflect.DeepEqual(got.IPv4, wantIPs) {
		t.Errorf("IPv4 = %v, want %v (file events must not leak IPs)", got.IPv4, wantIPs)
	}
}

func TestExtractDedupAndSort(t *testing.T) {
	events := []proto.BehaviorEvent{
		netEv(1, "http://a.example/x", ""),
		netEv(2, "http://a.example/x", "http://a.example/x"),
		netEv(3, "9.9.9.9", "1.1.1.1"),
		netEv(4, "1.1.1.1", "9.9.9.9"),
	}
	got := Extract(events, nil)
	if len(got.URLs) != 1 {
		t.Errorf("URLs not de-duplicated: %v", got.URLs)
	}
	if !reflect.DeepEqual(got.IPv4, []string{"1.1.1.1", "9.9.9.9"}) {
		t.Errorf("IPv4 not deduped/sorted: %v", got.IPv4)
	}
}

func TestExtractCategoryBuckets(t *testing.T) {
	events := []proto.BehaviorEvent{
		{Seq: 1, Category: proto.CatSync, Action: "create", Target: "Global\\Mutex_ABC"},
		{Seq: 2, Category: proto.CatRegistry, Action: "setvalue", Target: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Evil`},
		{Seq: 3, Category: proto.CatFile, Action: "write", Target: `C:\Users\me\Notes.txt`},
		{Seq: 4, Category: proto.CatFile, Action: "read", Target: `C:\Users\me\innocent.bin`},
	}
	got := Extract(events, nil)
	if !reflect.DeepEqual(got.Mutexes, []string{"Global\\Mutex_ABC"}) {
		t.Errorf("Mutexes = %v", got.Mutexes)
	}
	if len(got.Registry) != 1 || !strings.Contains(got.Registry[0], "CurrentVersion\\Run") {
		t.Errorf("Registry = %v", got.Registry)
	}
	if !reflect.DeepEqual(got.FilePaths, []string{`C:\Users\me\Notes.txt`}) {
		t.Errorf("FilePaths = %v (only write/create actions should count)", got.FilePaths)
	}
}

func TestExtractHashes(t *testing.T) {
	artifacts := []proto.Artifact{
		{Kind: "dropped_file", Name: "x.exe", SHA256: "aa11", Size: 10},
		{Kind: "screenshot", Name: "s.png", SHA256: "", Size: 5},
	}
	got := Extract(nil, artifacts)
	if len(got.Hashes) != 1 || got.Hashes[0].SHA256 != "aa11" || got.Hashes[0].Name != "x.exe" {
		t.Errorf("Hashes = %+v", got.Hashes)
	}
}

func TestExtractEmpty(t *testing.T) {
	got := Extract(nil, nil)
	if len(got.URLs)+len(got.Domains)+len(got.IPv4)+len(got.Mutexes)+len(got.Registry)+len(got.FilePaths)+len(got.Hashes) != 0 {
		t.Errorf("empty input produced non-empty IOC set: %+v", got)
	}
	// sorted() returns empty slices, not nil — JSON renders as [] consistently.
	if got.Domains == nil {
		t.Error("Domains should be an empty slice, not nil")
	}
}

func TestLooksLikeDomain(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"example.com", true},
		{"sub.example.com", true},
		{"localhost", false},
		{"bad_tld.c0m", false},
		{"file.exe", true}, // two labels, alpha tld — extractor only applies it to URL hosts
		{"192.168.1.1", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := looksLikeDomain(tt.in); got != tt.want {
			t.Errorf("looksLikeDomain(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}
