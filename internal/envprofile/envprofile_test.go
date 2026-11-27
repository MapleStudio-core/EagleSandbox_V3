package envprofile

import (
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestGenerateDeterministic(t *testing.T) {
	tests := []struct{ seed string }{
		{"task-1"}, {"task-2"}, {"eagle-9f3a"}, {""},
	}
	for _, tt := range tests {
		t.Run("seed "+tt.seed, func(t *testing.T) {
			a := Generate(tt.seed)
			b := Generate(tt.seed)
			// Wall-clock derived fields are excluded from the determinism check.
			a.GeneratedAt, b.GeneratedAt = 0, 0
			a.LastBootMicros, b.LastBootMicros = 0, 0
			if !reflect.DeepEqual(a, b) {
				t.Errorf("Generate(%q) not deterministic:\n%+v\n%+v", tt.seed, a, b)
			}
		})
	}
}

func TestGenerateDifferentSeedsDiffer(t *testing.T) {
	a := Generate("task-a")
	b := Generate("task-b")
	a.GeneratedAt, b.GeneratedAt = 0, 0
	if a.Hostname == b.Hostname && a.MacAddress == b.MacAddress && a.CpuName == b.CpuName {
		t.Error("different seeds produced identical profiles")
	}
}

var reMAC = regexp.MustCompile(`^[0-9A-F]{2}(-[0-9A-F]{2}){5}$`)

func TestGenerateNoVirtualizationTells(t *testing.T) {
	seeds := []string{"t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9", "t10", "t11", "t12"}
	for _, seed := range seeds {
		p := Generate(seed)
		t.Run(seed, func(t *testing.T) {
			identifiers := map[string]string{
				"hostname":            p.Hostname,
				"bios_vendor":         p.BiosVendor,
				"board_vendor":        p.BoardVendor,
				"board_product":       p.BoardProduct,
				"disk_model":          p.DiskModel,
				"gpu_name":            p.GpuName,
				"cpu_name":            p.CpuName,
				"system_manufacturer": p.SystemManufacturer,
			}
			for field, v := range identifiers {
				if LooksVirtualized(v) {
					t.Errorf("%s %q betrays virtualization", field, v)
				}
			}
			if !reMAC.MatchString(p.MacAddress) {
				t.Errorf("mac %q malformed", p.MacAddress)
			}
			if IsVirtualizationOUI(p.MacAddress) {
				t.Errorf("mac %q uses virtualization OUI", p.MacAddress)
			}
			// first octet must be globally unique (locally-administered bit clear)
			first := strings.SplitN(p.MacAddress, "-", 2)[0]
			if b, err := strconv.ParseUint(first, 16, 8); err == nil && b&0x02 != 0 {
				t.Errorf("mac %q has locally-administered bit set", p.MacAddress)
			}
			if p.LogicalProcessors < 2 {
				t.Errorf("logical processors %d below 2", p.LogicalProcessors)
			}
			if p.RamMB < 2048 {
				t.Errorf("ram %dMB below 2GB", p.RamMB)
			}
			if !p.MousePresent || !p.KeyboardPresent {
				t.Error("input peripherals must be present")
			}
			if len(p.Hostname) < 4 || !strings.HasPrefix(p.Hostname, "DESKTOP-") {
				t.Errorf("hostname %q not consumer-style", p.Hostname)
			}
		})
	}
}

func TestGenerateUptimeConsistency(t *testing.T) {
	for _, seed := range []string{"a", "b", "c", "d"} {
		p := Generate(seed)
		if p.UptimeSeconds < 7200 || p.UptimeSeconds >= 1209600 {
			t.Errorf("seed %s: uptime %ds outside plausible window", seed, p.UptimeSeconds)
		}
		want := p.GeneratedAt - p.UptimeSeconds*1_000_000
		if p.LastBootMicros != want {
			t.Errorf("seed %s: last boot %d != generated_at - uptime (%d)", seed, p.LastBootMicros, want)
		}
	}
}

func TestPickSoftwareDoesNotMutateCatalog(t *testing.T) {
	original := append([]string(nil), Catalog.SoftwarePool...)
	// Sequential generations must leave the global pool byte-identical.
	for i := 0; i < 20; i++ {
		p := Generate("mutation-check")
		if len(p.InstalledSoftware) < 6 || len(p.InstalledSoftware) > 10 {
			t.Fatalf("software count %d outside 6-10", len(p.InstalledSoftware))
		}
		seen := map[string]bool{}
		for _, s := range p.InstalledSoftware {
			if seen[s] {
				t.Errorf("duplicate software entry %q", s)
			}
			seen[s] = true
			var inPool bool
			for _, c := range original {
				if c == s {
					inPool = true
					break
				}
			}
			if !inPool {
				t.Errorf("software %q not from catalog", s)
			}
		}
		if !reflect.DeepEqual(original, Catalog.SoftwarePool) {
			t.Fatal("Catalog.SoftwarePool was mutated by Generate (pickSoftware in-place shuffle regression)")
		}
	}
}

func TestConcurrentGenerateRaceFree(t *testing.T) {
	// Concurrent Generate calls used to race on the shared software pool.
	// Run under -race to catch the data race; verify pool integrity either way.
	snapshot := append([]string(nil), Catalog.SoftwarePool...)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				Generate("race-seed")
			}
		}(i)
	}
	wg.Wait()
	if !reflect.DeepEqual(snapshot, Catalog.SoftwarePool) {
		t.Error("Catalog.SoftwarePool mutated by concurrent Generate calls")
	}
}
