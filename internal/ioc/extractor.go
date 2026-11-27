// Package ioc extracts static and behavioral Indicators of Compromise from a
// reported behavior stream. This is original code written for EagleSandbox and
// does not depend on any third-party intelligence format.
package ioc

import (
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/eaglesandbox/eaglesandbox/internal/proto"
)

// HashInfo describes a content hash extracted from an artifact.
type HashInfo struct {
	SHA256 string `json:"sha256"`
	Name   string `json:"name"`
	Kind   string `json:"kind"`
}

// IOCSet is the collection of indicators extracted from one analysis run.
type IOCSet struct {
	Domains   []string   `json:"domains"`
	IPv4      []string   `json:"ipv4"`
	URLs      []string   `json:"urls"`
	Mutexes   []string   `json:"mutexes"`
	Registry  []string   `json:"registry_keys"`
	FilePaths []string   `json:"file_paths"`
	Hashes    []HashInfo `json:"hashes"`
}

var (
	reIPv4 = regexp.MustCompile(`\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b`)
	reURL  = regexp.MustCompile(`(?:https?|ftp)://[^\s"'<>]+`)
)

// Extract scans events and artifacts and returns a de-duplicated IOC set.
func Extract(events []proto.BehaviorEvent, artifacts []proto.Artifact) IOCSet {
	domains := newSet()
	ips := newSet()
	urls := newSet()
	mutexes := newSet()
	registry := newSet()
	paths := newSet()
	var hashes []HashInfo

	for _, ev := range events {
		hay := ev.Target + " " + ev.Detail

		// URLs are unambiguous (scheme-anchored) and safe to extract from any
		// event field.
		for _, u := range reURL.FindAllString(hay, -1) {
			urls.add(normURL(u))
			if host := hostOf(u); host != "" {
				if reIPv4.MatchString(host) {
					ips.add(host)
				} else if looksLikeDomain(host) {
					domains.add(strings.ToLower(host))
				}
			}
		}

		// IPv4 extraction is restricted to network events. Domains are derived
		// exclusively from URL hosts (above) so that dotted file names or
		// executable base names are never mis-classified as domains.
		if ev.Category == proto.CatNetwork {
			for _, ip := range reIPv4.FindAllString(hay, -1) {
				ips.add(ip)
			}
		}

		switch ev.Category {
		case proto.CatSync:
			if ev.Target != "" {
				mutexes.add(ev.Target)
			}
		case proto.CatRegistry:
			if ev.Target != "" {
				registry.add(ev.Target)
			}
		case proto.CatFile:
			if ev.Action == "write" || ev.Action == "create" {
				if ev.Target != "" {
					paths.add(ev.Target)
				}
			}
		}
	}

	for _, a := range artifacts {
		if a.SHA256 != "" {
			hashes = append(hashes, HashInfo{SHA256: a.SHA256, Name: a.Name, Kind: a.Kind})
		}
	}

	return IOCSet{
		Domains:   domains.sorted(),
		IPv4:      ips.sorted(),
		URLs:      urls.sorted(),
		Mutexes:   mutexes.sorted(),
		Registry:  registry.sorted(),
		FilePaths: paths.sorted(),
		Hashes:    hashes,
	}
}

func normURL(u string) string {
	u = strings.TrimRight(u, ".,);")
	return u
}

func hostOf(raw string) string {
	p, err := url.Parse(raw)
	if err != nil || p.Host == "" {
		return ""
	}
	h := p.Host
	if i := strings.LastIndex(h, ":"); i > strings.LastIndex(h, "]") {
		h = h[:i]
	}
	return h
}

func looksLikeDomain(s string) bool {
	if strings.ContainsAny(s, "_/\\") {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 || strings.ContainsAny(tld, "0123456789") {
		return false
	}
	return true
}

// ---------------------------------------------------------------------------
// tiny ordered string set
// ---------------------------------------------------------------------------

type strSet struct {
	m map[string]struct{}
}

func newSet() *strSet { return &strSet{m: map[string]struct{}{}} }
func (s *strSet) add(v string) {
	if v == "" {
		return
	}
	s.m[v] = struct{}{}
}
func (s *strSet) sorted() []string {
	out := make([]string, 0, len(s.m))
	for k := range s.m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
