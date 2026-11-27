// Package containment encodes EagleSandbox's isolation guarantee: the analysis
// environment is network-isolated so that sample data can never leave the
// operator's control plane, and the guest agent only ever talks to the locally
// configured control plane (never an external/hostile endpoint).
//
// This is original code written for EagleSandbox. The package is the control-
// plane side of the guarantee; the guest agent enforces the same checks in C++
// (see agent/src/eagle_contain.cpp) before any upload.
package containment

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// Policy describes the isolation posture EagleSandbox enforces.
type Policy struct {
	// DefaultDenyEgress means the analysis VM has no route to the public
	// internet; the only permitted outbound channel is the control plane.
	DefaultDenyEgress bool
	// ControlPlaneOnly restricts uploads to the single operator-configured
	// endpoint (EAGLE_SERVER).
	ControlPlaneOnly bool
	// LocalStorageOnly guarantees the control plane never forwards sample data
	// to any third party; everything is written to the local data directory.
	LocalStorageOnly bool
}

// DefaultPolicy is the hardened posture EagleSandbox ships with.
func DefaultPolicy() Policy {
	return Policy{
		DefaultDenyEgress: true,
		ControlPlaneOnly:  true,
		LocalStorageOnly:  true,
	}
}

// String renders the policy as a human-readable summary.
func (p Policy) String() string {
	lines := []string{
		"containment policy:",
		fmt.Sprintf("  default-deny egress      : %v", p.DefaultDenyEgress),
		fmt.Sprintf("  control-plane-only upload: %v", p.ControlPlaneOnly),
		fmt.Sprintf("  local-storage-only        : %v", p.LocalStorageOnly),
	}
	if p.DefaultDenyEgress && p.ControlPlaneOnly && p.LocalStorageOnly {
		lines = append(lines, "  => sample data cannot leave the operator's control plane")
	}
	return strings.Join(lines, "\n")
}

// IsLocalOrPrivateHost reports whether a host refers to the loopback interface
// or an RFC 1918 private network. A public host must never receive sample data.
func IsLocalOrPrivateHost(host string) bool {
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".local") {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		// Unresolved hostname: treat as potentially public and refuse by default
		// unless it is an obvious local name.
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	return false
}

// ValidateEgressURL ensures an upload target cannot exfiltrate sample data to a
// public endpoint. It returns an error describing the leak if the host is not
// loopback or private.
func ValidateEgressURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("containment: invalid egress url %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("containment: egress url %q uses non-http scheme", raw)
	}
	host := u.Hostname()
	if strings.Contains(host, ":") {
		// strip any zone; already handled by Hostname()
	}
	if !IsLocalOrPrivateHost(host) {
		return fmt.Errorf(
			"containment: egress target %q is not a local/private host; "+
				"sending analysis data there would exfiltrate sample data", raw)
	}
	return nil
}

// MetadataEndpoints lists the cloud / link-local instance-metadata services
// that must never be reachable from an analysis guest: they hand out host
// credentials and are a standard escape path (MITRE ATT&CK T1552.005). The
// list is kept aligned with the guest-side sinkhole in
// agent/src/eagle_contain.cpp.
func MetadataEndpoints() []string {
	return []string{
		"169.254.169.254", // AWS / OpenStack / GCE-compatible IMDS
		"169.254.170.2",   // ECS task metadata
		"100.100.100.100", // Alibaba Cloud IMDS
		"fd00:ec2::254",   // AWS IPv6 IMDS
		"metadata.google.internal",
		"metadata.goog",
		"metadata.tencentyun.com",
	}
}

// isMetadataHost reports whether host names a known metadata endpoint.
func isMetadataHost(host string) bool {
	h := strings.ToLower(host)
	for _, m := range MetadataEndpoints() {
		if h == strings.ToLower(m) {
			return true
		}
	}
	return false
}

// Enforce applies a full Policy to one prospective egress URL and returns an
// error describing the leak if the posture forbids it. It composes
// ValidateEgressURL with the stricter control-plane-only rule: under
// ControlPlaneOnly even link-local addresses (which IsLocalOrPrivateHost
// accepts as "private") are refused when they name a metadata endpoint,
// because reaching IMDS from the guest would leak host credentials.
func Enforce(rawURL string, p Policy) error {
	if !p.DefaultDenyEgress && !p.ControlPlaneOnly {
		return nil // permissive posture: egress is not restricted
	}
	if err := ValidateEgressURL(rawURL); err != nil {
		return err
	}
	if p.ControlPlaneOnly {
		if host := HostFromTarget(rawURL); isMetadataHost(host) {
			return fmt.Errorf(
				"containment: egress target %q is a metadata endpoint; "+
					"control-plane-only posture refuses it (sinkholed by policy)", rawURL)
		}
	}
	return nil
}

// Check validates the control-plane deployment for safe isolation and returns a
// list of advisory warnings. bindAddr is the address the control plane listens
// on (egress of *analysis results* is fine because it is the operator's own
// console); dataDir is where reports are stored.
func Check(bindAddr, dataDir string) []string {
	var warns []string
	if bindAddr == "" || strings.HasPrefix(bindAddr, ":") ||
		strings.HasPrefix(bindAddr, "0.0.0.0") || strings.HasPrefix(bindAddr, "[::]") {
		warns = append(warns,
			"control plane is exposed on all interfaces ("+bindAddr+"); "+
				"bind to 127.0.0.1 or a private address to keep it off public networks")
	}
	if dataDir == "" {
		warns = append(warns, "no data directory configured; reports will not be persisted")
	}
	return warns
}
