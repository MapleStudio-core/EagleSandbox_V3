// eagle_contain.h - original containment (no-exfiltration) guard.
//
// The guest agent must never transmit analysis data to a public / hostile
// endpoint. This module validates the configured control-plane URL before any
// upload so that sample data cannot leave the operator's isolated analysis
// network. It also exposes the sinkhole deny-list (cloud metadata endpoints)
// and shared-folder mount probing used to flag escape precursors. The
// interception logic is independently authored and contains no code or style
// derived from any third-party project. The checks mirror the control-plane
// package internal/containment (Go) so both sides agree on what "private" and
// "metadata endpoint" mean.
#pragma once

#include <string>
#include <vector>

namespace eagle {

// ValidateEgressTarget verifies that the upload destination is a local or
// private host (loopback or RFC 1918) and is *not* an instance-metadata
// endpoint. It returns true only if sending the report there is safe; a
// public target would exfiltrate sample data and is rejected. The host is
// extracted from the URL (http/https) by WinHTTP.
bool ValidateEgressTarget(const std::string& server);

// SanitizeServerHost returns the lower-cased host portion of the server URL
// (used for logging). It returns an empty string on parse failure.
std::string SanitizeServerHost(const std::string& server);

// MetadataEndpoints lists the cloud / link-local instance-metadata services
// that must never be reachable from the analysis guest (kept identical to
// the Go control plane's containment.MetadataEndpoints()).
std::vector<std::string> MetadataEndpoints();

// IsMetadataEndpoint reports whether a host string (with optional [brackets]
// and :port) names one of the sinkholed metadata endpoints.
bool IsMetadataEndpoint(const std::string& host);

// DetectSharedMounts probes well-known shared-folder transports that bridge
// the guest to the hypervisor host (VMware hgfs, VirtualBox VBoxSF/VBoxTray,
// 9p and virtio-fs mount points) plus boundary-revealing environment
// variables (WSL / container). Each returned string is one detected
// indicator; an empty result means no shared transport was found. The probe
// is read-only and never follows the mount.
std::vector<std::string> DetectSharedMounts();

}  // namespace eagle
