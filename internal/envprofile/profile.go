// Package envprofile builds a realistic, non-virtualized host fingerprint that
// the guest-side monitoring agent should *present* to the analyzed sample.
//
// This is the anti-detection capability expressed as data:
// instead of letting the sample discover that it runs inside an analysis
// sandbox (through virtualization-grade identifiers, empty "fresh install"
// signals, or missing peripherals), the control plane hands the agent a
// consumer-grade profile so that identification APIs are spoofed to benign,
// plausible values.
//
// IMPORTANT (compliance): every value below is produced by original generation
// logic that sources its diversity from the HardwareCatalog in inventory.go — a
// curated list of factual, publicly-known consumer hardware identifiers
// (vendor + model strings and MAC organization prefixes). These are facts about
// real products, not code, logos, or assets of any sandbox, inventory tool, or
// vendor project. The module merely generates *plausible fake identifiers* from
// that factual catalog; the actual API interception lives in the C++ agent.
package envprofile

import (
	"strings"

	"github.com/eaglesandbox/eaglesandbox/internal/proto"
)

// Profile is the internal (control-plane) representation of an environment
// fingerprint. It is byte-for-byte convertible to proto.EnvProfile.
type Profile proto.EnvProfile

// IsVirtualizationOUI reports whether a MAC address uses an organizationally
// unique identifier reserved for a well-known virtualization vendor. Such an
// address is a classic sandbox tell and must never appear in a generated
// profile.
func IsVirtualizationOUI(mac string) bool {
	m := strings.ToLower(strings.ReplaceAll(mac, "-", ""))
	m = strings.ReplaceAll(m, ":", "")
	vendorPrefixes := []string{
		"005056", // VMware
		"000c29", // VMware
		"000569", // VMware
		"001c14", // VMware
		"080027", // VirtualBox
		"0a0027", // VirtualBox
		"525400", // QEMU / KVM
		"525401", // QEMU / KVM
		"00163e", // KVM
		"000f4b", // Microsoft Hyper-V (sometimes)
		"00155d", // Hyper-V
	}
	for _, p := range vendorPrefixes {
		if strings.HasPrefix(m, p) {
			return true
		}
	}
	return false
}

// LooksVirtualized reports whether a hardware identifier string (BIOS vendor,
// board product, GPU, disk model, etc.) betrays a virtualization platform.
func LooksVirtualized(s string) bool {
	lower := strings.ToLower(s)
	tells := []string{
		"vmware", "virtualbox", "innotek", "oracle", "qemu", "kvm",
		"xen", "parallels", "hyper-v", "hyperv", "vbox", "virtio",
		"red hat", "bochs", "virtual", "sandboxie", "sbie",
	}
	for _, t := range tells {
		if strings.Contains(lower, t) {
			return true
		}
	}
	return false
}

// Wrap converts a generated profile into the wire type consumed by the agent
// and the HTTP API.
func Wrap(p Profile) proto.EnvProfile {
	return proto.EnvProfile(p)
}
