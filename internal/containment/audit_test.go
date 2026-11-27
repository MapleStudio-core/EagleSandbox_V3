package containment

import (
	"testing"

	"github.com/eaglesandbox/eaglesandbox/internal/proto"
)

func netEv(seq int64, target string) proto.BehaviorEvent {
	return proto.BehaviorEvent{
		Seq: seq, API: "WinHttpConnect", Category: proto.CatNetwork,
		PID: 400, ProcessName: "sample.exe", Action: "connect", Target: target,
	}
}

func TestHostFromTarget(t *testing.T) {
	cases := []struct{ in, want string }{
		{"http://evil.example.com/exfil?a=1", "evil.example.com"},
		{"https://10.0.0.1:8443/api", "10.0.0.1"},
		{"8.8.8.8:53", "8.8.8.8"},
		{"169.254.169.254", "169.254.169.254"},
		{"[fd00:ec2::254]:80", "fd00:ec2::254"},
		{"metadata.google.internal/latest", "metadata.google.internal"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := HostFromTarget(tc.in); got != tc.want {
			t.Errorf("HostFromTarget(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestAuditEgress(t *testing.T) {
	events := []proto.BehaviorEvent{
		netEv(1, "http://10.0.0.1:8080/api/v1/events"),                     // allowed (control plane)
		netEv(2, "http://192.168.5.5:445/smb"),                             // private
		netEv(3, "http://evil.example.com/exfil"),                          // public
		netEv(4, "http://evil.example.com/exfil2"),                         // public, aggregates
		netEv(5, "http://169.254.169.254/latest/meta"),                     // metadata
		{Seq: 6, API: "CreateFileW", Category: proto.CatFile, Target: "x"}, // ignored
	}
	audit := AuditEgress(events, []string{"10.0.0.1"})

	if audit.NetworkEvents != 5 {
		t.Errorf("NetworkEvents = %d, want 5", audit.NetworkEvents)
	}
	if len(audit.Allowed) != 1 || audit.Allowed[0].Host != "10.0.0.1" {
		t.Errorf("Allowed = %+v", audit.Allowed)
	}
	if len(audit.Private) != 1 || audit.Private[0].Host != "192.168.5.5" {
		t.Errorf("Private = %+v", audit.Private)
	}
	if len(audit.Public) != 1 || audit.Public[0].Count != 2 {
		t.Errorf("Public = %+v, want one host with count 2", audit.Public)
	}
	if len(audit.Public[0].Seqs) != 2 {
		t.Errorf("Public seqs = %v", audit.Public[0].Seqs)
	}
	if len(audit.Metadata) != 1 || audit.Metadata[0].Host != "169.254.169.254" {
		t.Errorf("Metadata = %+v", audit.Metadata)
	}
	if audit.Verdict != "leak-attempt" {
		t.Errorf("Verdict = %q, want leak-attempt", audit.Verdict)
	}
}

func TestAuditEgressContained(t *testing.T) {
	events := []proto.BehaviorEvent{
		netEv(1, "http://127.0.0.1:8080"),
		netEv(2, "http://10.0.0.1:8080"),
	}
	audit := AuditEgress(events, []string{"10.0.0.1"})
	if audit.Verdict != "contained" {
		t.Errorf("Verdict = %q, want contained", audit.Verdict)
	}
	if len(audit.Public) != 0 || len(audit.Metadata) != 0 {
		t.Errorf("no public/metadata hits expected: %+v %+v", audit.Public, audit.Metadata)
	}
}

func TestAuditEgressNoEgress(t *testing.T) {
	audit := AuditEgress(nil, nil)
	if audit.Verdict != "no-egress" || audit.NetworkEvents != 0 {
		t.Errorf("empty stream: %+v", audit)
	}
}

func TestSinkholePolicy(t *testing.T) {
	p := SinkholePolicy()
	want := map[string]bool{
		"169.254.169.254":          false,
		"100.100.100.100":          false,
		"fd00:ec2::254":            false,
		"metadata.google.internal": false,
		"169.254.0.0/16":           false,
	}
	for _, e := range p {
		if _, ok := want[e]; ok {
			want[e] = true
		}
	}
	for k, seen := range want {
		if !seen {
			t.Errorf("SinkholePolicy missing %q", k)
		}
	}
}

func TestIntegrity(t *testing.T) {
	cases := []struct {
		name        string
		gaps        int
		missing     bool
		wantScore   int
		wantHealthy bool
	}{
		{"perfect", 0, false, 100, true},
		{"one gap", 1, false, 85, true},
		{"four gaps capped", 10, false, 40, false},
		{"agent silent", 0, true, 60, false},
		{"gaps + silent", 2, true, 30, false},
	}
	for _, tc := range cases {
		p := Integrity(tc.gaps, tc.missing)
		if p.Score != tc.wantScore || p.Healthy != tc.wantHealthy {
			t.Errorf("%s: got %+v, want score %d healthy %v",
				tc.name, p, tc.wantScore, tc.wantHealthy)
		}
		if tc.gaps > 0 && len(p.Issues) == 0 {
			t.Errorf("%s: issues must explain the gaps", tc.name)
		}
	}
}
