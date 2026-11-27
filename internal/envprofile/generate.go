package envprofile

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand"
	"time"
)

// Generate produces a deterministic, realistic, non-virtualized host profile
// from a seed string (typically the task id). The output is guaranteed to be
// free of virtualization tells: the MAC uses a consumer OUI, and every
// hardware identifier string passes LooksVirtualized.
func Generate(seed string) Profile {
	h := sha256.Sum256([]byte("eagle-envprofile::" + seed))
	r := rand.New(rand.NewSource(int64(binary.BigEndian.Uint64(h[:8]))))

	p := Profile{}
	p.GeneratedAt = time.Now().UnixMicro()
	p.Hostname = "DESKTOP-" + upperAlnum(r, 7)
	p.Username = pick(r, []string{"alex", "maria", "john", "chen", "sofia", "liam", "noah", "emma", "yuki", "omar", "lucas", "mia"})
	p.Domain = pick(r, []string{"WORKGROUP", "OFFICE", "CORP", "HOME"})
	p.MacAddress = consumerMAC(r, Catalog.ConsumerOUI)

	p.SystemManufacturer = pick(r, Catalog.SystemManufacturers)
	p.BiosVendor = pick(r, Catalog.BiosVendors)
	p.BiosSerial = upperAlnum(r, 14)
	p.BiosVersion = pick(r, Catalog.BiosVersions)
	p.BiosReleaseDate = pick(r, Catalog.BiosReleaseDates)
	p.BoardVendor = pick(r, Catalog.BoardVendors)
	p.BoardProduct = pick(r, Catalog.BoardProducts)
	p.DiskModel = pick(r, Catalog.DiskModels)
	p.DiskSerial = pick(r, Catalog.DiskSerialPrefixes) + upperAlnum(r, 10)
	p.GpuName = pick(r, Catalog.GpuModels)
	p.GpuDriverVersion = pick(r, Catalog.GpuDriverVersions)
	p.CpuName = pick(r, Catalog.CpuModels)

	p.ProcessorCount = 1 + r.Intn(2) // 1-2 physical packages
	p.LogicalProcessors = pick(r, []int{4, 6, 8, 12, 16})
	p.RamMB = pick(r, []int{8192, 16384, 32768})

	p.ScreenWidth = pick(r, []int{1920, 1366, 2560, 1536})
	p.ScreenHeight = pick(r, []int{1080, 768, 1440, 864})
	p.MousePresent = true
	p.KeyboardPresent = true

	p.InstalledSoftware = pickSoftware(r, Catalog.SoftwarePool)
	p.SystemLocale = pick(r, []string{"en-US", "de-DE", "zh-CN", "fr-FR", "ja-JP"})

	// Simulate a "used" machine: uptime between 2 hours and ~14 days.
	p.UptimeSeconds = int64(7200 + r.Intn(1209600-7200))
	p.LastBootMicros = p.GeneratedAt - p.UptimeSeconds*1_000_000
	return p
}

// consumerMAC returns a MAC address built from a consumer-grade OUI so that the
// generated profile never leaks a virtualization vendor prefix.
func consumerMAC(r *rand.Rand, ouis []OUIRecord) string {
	rec := ouis[r.Intn(len(ouis))]
	tail := fmt.Sprintf("%02X%02X%02X", r.Intn(256), r.Intn(256), r.Intn(256))
	raw := rec.OUI + tail
	return raw[0:2] + "-" + raw[2:4] + "-" + raw[4:6] + "-" + raw[6:8] + "-" + raw[8:10] + "-" + raw[10:12]
}

// pickSoftware selects a plausible, varied set of desktop applications to make
// the environment look like a real workstation rather than a clean VM snapshot.
// The shuffle runs on a private copy: the shared Catalog slice must never be
// mutated in place, or concurrent Generate calls would race and permanently
// corrupt the global pool.
func pickSoftware(r *rand.Rand, pool []string) []string {
	cp := append([]string(nil), pool...)
	// deterministic shuffle
	n := len(cp)
	for i := n - 1; i > 0; i-- {
		j := r.Intn(i + 1)
		cp[i], cp[j] = cp[j], cp[i]
	}
	k := 6 + r.Intn(5) // 6-10 packages
	if k > n {
		k = n
	}
	return cp[:k]
}

func pick[T any](r *rand.Rand, list []T) T {
	return list[r.Intn(len(list))]
}

// upperAlnum returns n uppercase alphanumeric characters.
func upperAlnum(r *rand.Rand, n int) string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, n)
	for i := range b {
		b[i] = chars[r.Intn(len(chars))]
	}
	return string(b)
}
