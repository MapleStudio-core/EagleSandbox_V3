package containment

import (
	"strings"
	"testing"
)

func TestDefaultPolicy(t *testing.T) {
	p := DefaultPolicy()
	if !p.DefaultDenyEgress || !p.ControlPlaneOnly || !p.LocalStorageOnly {
		t.Fatalf("DefaultPolicy must be fully hardened, got %+v", p)
	}
	s := p.String()
	if !strings.Contains(s, "cannot leave") {
		t.Errorf("policy summary should state the isolation guarantee: %q", s)
	}
}

func TestIsLocalOrPrivateHost(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"", true},
		{"localhost", true},
		{"eagle.local", true},
		{"127.0.0.1", true},
		{"::1", true},
		{"10.1.2.3", true},
		{"192.168.0.7", true},
		{"172.16.5.4", true},
		{"172.31.255.1", true},
		{"169.254.1.1", true}, // link-local is inside the segment
		{"172.32.0.1", false},
		{"8.8.8.8", false},
		{"evil.example.com", false},
		{"100.100.100.100", false},
	}
	for _, tc := range cases {
		if got := IsLocalOrPrivateHost(tc.host); got != tc.want {
			t.Errorf("IsLocalOrPrivateHost(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestValidateEgressURL(t *testing.T) {
	cases := []struct {
		url     string
		wantErr bool
	}{
		{"http://127.0.0.1:8080/api/v1/events", false},
		{"http://10.0.0.1:8080", false},
		{"https://eagle.local/report", false},
		{"http://evil.example.com/exfil", true},
		{"http://8.8.8.8", true},
		{"ftp://127.0.0.1/file", true},         // non-http scheme
		{"http://%zz", true},                   // parse failure (invalid escape)
		{"http://[fd00:ec2::254]/meta", false}, // ULA counts as private here;
		// Enforce below adds the metadata rejection on top.
	}
	for _, tc := range cases {
		err := ValidateEgressURL(tc.url)
		if (err != nil) != tc.wantErr {
			t.Errorf("ValidateEgressURL(%q) err=%v, wantErr=%v", tc.url, err, tc.wantErr)
		}
	}
}

func TestEnforce(t *testing.T) {
	hardened := DefaultPolicy()
	cases := []struct {
		name    string
		url     string
		policy  Policy
		wantErr bool
	}{
		{"control plane ok", "http://10.0.0.1:8080/api/v1/events", hardened, false},
		{"public refused", "http://evil.example.com/x", hardened, true},
		{"metadata refused under control-plane-only",
			"http://169.254.169.254/latest/meta-data/", hardened, true},
		{"ipv6 metadata refused under control-plane-only",
			"http://[fd00:ec2::254]/meta", hardened, true},
		{"metadata link-local accepted by bare ValidateEgressURL",
			"http://169.254.169.254/", Policy{DefaultDenyEgress: true}, false},
		{"permissive posture allows public", "http://evil.example.com/x",
			Policy{LocalStorageOnly: true}, false},
		{"non-http scheme refused", "ftp://127.0.0.1/x", hardened, true},
	}
	for _, tc := range cases {
		err := Enforce(tc.url, tc.policy)
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: Enforce(%q) err=%v, wantErr=%v", tc.name, tc.url, err, tc.wantErr)
		}
	}
}

func TestMetadataEndpoints(t *testing.T) {
	m := MetadataEndpoints()
	if len(m) == 0 {
		t.Fatal("MetadataEndpoints must not be empty")
	}
	for _, want := range []string{"169.254.169.254", "100.100.100.100", "fd00:ec2::254",
		"metadata.google.internal"} {
		found := false
		for _, e := range m {
			if e == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("MetadataEndpoints missing %q", want)
		}
	}
}

func TestCheck(t *testing.T) {
	if w := Check("0.0.0.0:8080", "/data"); len(w) != 1 {
		t.Errorf("expected exposure warning, got %v", w)
	}
	if w := Check("127.0.0.1:8080", ""); len(w) != 1 {
		t.Errorf("expected missing-datadir warning, got %v", w)
	}
	if w := Check("127.0.0.1:8080", "/data"); len(w) != 0 {
		t.Errorf("expected no warnings, got %v", w)
	}
}
