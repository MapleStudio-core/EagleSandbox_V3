package containment

import (
	"strings"
	"testing"

	"github.com/eaglesandbox/eaglesandbox/internal/proto"
)

func ev(seq int64, api, target string) proto.BehaviorEvent {
	return proto.BehaviorEvent{
		Seq: seq, API: api, Category: proto.CatFile,
		PID: 400, ProcessName: "sample.exe", Action: "open", Target: target,
	}
}

func TestDetectEscapeVectors(t *testing.T) {
	cases := []struct {
		name     string
		event    proto.BehaviorEvent
		wantVect string // expected VectorID ("" = expect no finding)
	}{
		{"dockerenv", ev(1, "CreateFileW", `C:\.dockerenv`), "EAGLE-ESC-101"},
		{"cgroup", ev(2, "open", "/proc/self/cgroup"), "EAGLE-ESC-102"},
		{"nsenter", ev(3, "execve", "/usr/bin/nsenter -t 1 -m"), "EAGLE-ESC-103"},
		{"wsl", ev(4, "CreateProcessW", "wsl.exe -e whoami"), "EAGLE-ESC-104"},
		{"kubectl", ev(5, "CreateProcessW", "kubectl get pods"), "EAGLE-ESC-105"},
		{"virsh", ev(6, "CreateProcessW", "virsh list --all"), "EAGLE-ESC-106"},
		{"vmci", ev(7, "CreateFileW", `\\.\vmci`), "EAGLE-ESC-201"},
		{"hgfs", ev(8, "CreateFileW", `\\.\hgfs`), "EAGLE-ESC-202"},
		{"vboxsf", ev(9, "CreateFileW", `\\vboxsvr\share`), "EAGLE-ESC-203"},
		{"virtiofs", ev(10, "mount", "-t virtiofs tag /mnt/shared"), "EAGLE-ESC-204"},
		{"vsock", ev(11, "socket", "AF_VSOCK cid=2"), "EAGLE-ESC-205"},
		{"com-ioctl", proto.BehaviorEvent{Seq: 12, API: "DeviceIoControl",
			Category: proto.CatFile, Target: `\\.\COM1`,
			Detail: "IOCTL_SERIAL_SET_BAUD_RATE"}, "EAGLE-ESC-206"},
		{"backdoor", ev(13, "CreateFileW", "vmware backdoor 0x5658"), "EAGLE-ESC-207"},
		{"qga", ev(14, "CreateFileW", `\\.\pipe\org.qemu.guest_agent.0`), "EAGLE-ESC-208"},
		{"clipboard", ev(15, "CreateProcessW", "vmtoolsd.exe --clipr"), "EAGLE-ESC-209"},
		{"arp", ev(16, "CreateProcessW", "arp -a"), "EAGLE-ESC-301"},
		{"traceroute", ev(17, "CreateProcessW", "tracert 8.8.8.8"), "EAGLE-ESC-302"},
		{"gw-scan", ev(18, "connect", "192.168.122.1:22"), "EAGLE-ESC-303"},
		{"metadata", ev(19, "connect", "169.254.169.254:80"), "EAGLE-ESC-304"},
		{"usb", ev(20, "CreateFileW", `\\.\usb`), "EAGLE-ESC-401"},
		{"bluetooth", ev(21, "CreateFileW", `\\.\BTHUSB`), "EAGLE-ESC-402"},
		// negatives: benign activity must not fire any vector
		{"benign-file", ev(22, "CreateFileW", `C:\Users\bob\report.docx`), ""},
		{"benign-reg", ev(23, "RegSetValueExW",
			`HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater`), ""},
	}
	for _, tc := range cases {
		got := DetectEscapeVectors([]proto.BehaviorEvent{tc.event})
		if tc.wantVect == "" {
			if len(got) != 0 {
				t.Errorf("%s: expected no findings, got %v", tc.name, got)
			}
			continue
		}
		if len(got) == 0 {
			t.Fatalf("%s: expected %s, got none", tc.name, tc.wantVect)
		}
		found := false
		for _, f := range got {
			if f.VectorID == tc.wantVect {
				found = true
				if len(f.Evidence) == 0 || len(f.EventSeqs) == 0 {
					t.Errorf("%s: finding must carry evidence and seqs", tc.name)
				}
				if f.Control == "" || f.Severity == "" || f.Technique == "" {
					t.Errorf("%s: finding must carry technique/severity/control", tc.name)
				}
			}
		}
		if !found {
			ids := make([]string, len(got))
			for i, f := range got {
				ids[i] = f.VectorID
			}
			t.Errorf("%s: expected %s, got %v", tc.name, tc.wantVect, ids)
		}
	}
}

func TestDetectEscapeVectorsAggregates(t *testing.T) {
	events := []proto.BehaviorEvent{
		ev(1, "CreateFileW", `\\.\vmci`),
		ev(2, "CreateFileW", `C:\Windows\System32\notepad.exe`),
		ev(3, "CreateFileW", `\\.\vmci`),
	}
	got := DetectEscapeVectors(events)
	var vmci *EscapeFinding
	for i := range got {
		if got[i].VectorID == "EAGLE-ESC-201" {
			vmci = &got[i]
		}
	}
	if vmci == nil {
		t.Fatal("vmci vector not found")
	}
	if len(vmci.EventSeqs) != 2 {
		t.Errorf("expected 2 aggregated seqs, got %v", vmci.EventSeqs)
	}
}

func TestDetectEscapeVectorsEmpty(t *testing.T) {
	if got := DetectEscapeVectors(nil); got != nil {
		t.Errorf("empty input must yield no findings, got %v", got)
	}
}

func TestEscapeCatalogShape(t *testing.T) {
	for _, v := range escapeCatalog {
		if !strings.HasPrefix(v.id, "EAGLE-ESC-") {
			t.Errorf("bad vector id %q", v.id)
		}
		if v.name == "" || v.severity == "" || v.technique == "" || v.control == "" {
			t.Errorf("vector %s incomplete", v.id)
		}
		if len(v.apis) == 0 && len(v.needles) == 0 {
			t.Errorf("vector %s matches everything", v.id)
		}
		for _, n := range v.needles {
			if n != strings.ToLower(n) {
				t.Errorf("vector %s needle %q not lower-cased", v.id, n)
			}
		}
	}
}
