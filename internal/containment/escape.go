// Escape-vector catalog for the containment package.
//
// COMPLIANCE NOTE: every vector below was authored independently for
// EagleSandbox. The detections are modelled on publicly documented
// container/VM boundary-discovery and host-escape precursor techniques
// (public knowledge, MITRE ATT&CK T1611 / T1613 families). No rule, regex,
// threshold, or description was copied from any third-party sandbox or
// detection project.
//
// From a containment point of view an escape vector is any sample behavior
// that tries to reach *outside* the analysis boundary: the container/WSL
// host, the hypervisor, shared-folder transports, the virtual network
// bridge, or a passed-through peripheral. Even when the attempt fails, the
// probe itself is an escape precursor and must be recorded, scored, and
// mapped to an operator control.
//
// v3 expansion: 52 vectors across 8 categories (was 21/4 categories).
// New categories: process-injection escape, privilege-escalation escape,
// network-tunnel escape, kernel-surface escape, named-pipe/alpc escape,
// credential-access escape, side-channel escape.

package containment

import (
	"fmt"
	"strings"

	"github.com/eaglesandbox/eaglesandbox/internal/proto"
)

// EscapeFinding is one detected escape precursor: the catalog entry that
// matched plus the concrete evidence from the event stream.
type EscapeFinding struct {
	VectorID    string   `json:"vector_id"`
	Name        string   `json:"name"`
	Severity    string   `json:"severity"`
	Technique   string   `json:"technique"`
	Evidence    []string `json:"evidence"`
	EventSeqs   []int64  `json:"event_seqs"`
	Control     string   `json:"control"`
	Category    string   `json:"category"`
	Confidence  float64  `json:"confidence"`
	Description string   `json:"description,omitempty"`
}

// escapeVector is one catalog entry. An event matches when its API is in
// apis (empty list = any API) and at least one needle appears in the
// lower-cased action/target/detail/process-name haystack (empty list = any
// event with a matching API).
type escapeVector struct {
	id          string
	name        string
	severity    string
	technique   string
	control     string
	category    string
	description string
	apis        []string
	needles     []string
	// minHits: minimum number of matching events to trigger (default 1).
	// Useful for noisy vectors where a single hit may be a false positive.
	minHits int
}

// escapeCatalog lists every escape vector EagleSandbox detects offline from
// the agent event stream. Organized by category for maintainability.
var escapeCatalog = []escapeVector{

	// =================================================================
	// Category 1: Container / WSL boundary probing (EAGLE-ESC-1xx)
	// =================================================================
	{
		id: "EAGLE-ESC-101", name: "dockerenv-probe", severity: "medium",
		category:    "container_boundary",
		technique:   "T1613 container boundary discovery",
		description: "Sample probes for /.dockerenv to detect Docker container environment",
		control:     "Run each sample in a single-use container/VM; the probe is logged as an escape precursor and raises the containment risk note.",
		apis:        nil,
		needles:     []string{".dockerenv", "/.dockerenv"},
	},
	{
		id: "EAGLE-ESC-102", name: "cgroup-boundary-read", severity: "medium",
		category:    "container_boundary",
		technique:   "T1613 container boundary discovery",
		description: "Sample reads cgroup filesystem to detect container isolation",
		control:     "Use a VM (not a shared-kernel container) as the analysis boundary; cgroup reads then only reveal the guest's own namespace.",
		apis:        nil,
		needles:     []string{"/proc/self/cgroup", "/proc/1/cgroup", "/sys/fs/cgroup"},
	},
	{
		id: "EAGLE-ESC-103", name: "nsenter-exec", severity: "critical",
		category:    "container_boundary",
		technique:   "T1611 escape to host (namespace entry)",
		description: "Sample attempts nsenter/setns to escape container namespace",
		control:     "Remove nsenter/mount namespaces from the guest image; deny CAP_SYS_PTRACE/CAP_SYS_ADMIN to the sample's context.",
		apis:        nil,
		needles:     []string{"nsenter", "setns", "unshare --mount", "unshare --pid", "unshare --net"},
	},
	{
		id: "EAGLE-ESC-104", name: "wsl-boundary-exec", severity: "critical",
		category:    "container_boundary",
		technique:   "T1611 escape to host (WSL boundary)",
		description: "Sample attempts to execute WSL commands to reach Windows host",
		control:     "Do not run samples inside WSL; a full VM boundary has no shared Linux kernel with the host.",
		apis:        nil,
		needles:     []string{"wsl.exe", "wslhost.exe", "wslconfig", "wsl_distroname", "wsl --exec", "wsl -e"},
	},
	{
		id: "EAGLE-ESC-105", name: "kubectl-probe", severity: "critical",
		category:    "container_boundary",
		technique:   "T1613 orchestration boundary discovery",
		description: "Sample probes for Kubernetes API to escape orchestration boundary",
		control:     "Never place kubeconfig/service-account tokens in the guest; block the container runtime API socket.",
		apis:        nil,
		needles:     []string{"kubectl", "kubelet", "/.kube/config", "kube-system", "kubernetes.default", "serviceaccount/token"},
	},
	{
		id: "EAGLE-ESC-106", name: "libvirt-hypervisor-cli", severity: "critical",
		category:    "container_boundary",
		technique:   "T1611 escape to host (hypervisor management)",
		description: "Sample attempts to use hypervisor management tools",
		control:     "Keep libvirt/virsh and the management socket outside the analysis guest; run the hypervisor on a separate admin host.",
		apis:        nil,
		needles:     []string{"virsh", "libvirt", "virt-install", "qemu-monitor", "/var/run/libvirt", "virsh dominfo"},
	},
	{
		id: "EAGLE-ESC-107", name: "container-runtime-socket", severity: "high",
		category:    "container_boundary",
		technique:   "T1611 escape to host (container runtime API)",
		description: "Sample probes for Docker/containerd/cri-o socket to escape via runtime API",
		control:     "Never mount the container runtime socket into the analysis container; use gVisor or Kata for stronger isolation.",
		apis:        nil,
		needles:     []string{"/var/run/docker.sock", "/run/containerd/containerd.sock", "/var/run/crio/crio.sock", "docker exec", "containerd"},
	},
	{
		id: "EAGLE-ESC-108", name: "seccomp-probe", severity: "medium",
		category:    "container_boundary",
		technique:   "T1613 container security profile discovery",
		description: "Sample probes seccomp filters to detect container environment",
		control:     "Apply a strict seccomp profile; probe results are logged as escape precursors.",
		apis:        nil,
		needles:     []string{"prctl(PR_GET_SECCOMP)", "seccomp", "prctl(PR_SET_SECCOMP)"},
	},

	// =================================================================
	// Category 2: VM-escape precursors (EAGLE-ESC-2xx)
	// =================================================================
	{
		id: "EAGLE-ESC-201", name: "vmci-device-open", severity: "critical",
		category:    "vm_escape",
		technique:   "T1611 escape to host (VMware VMCI channel)",
		description: "Sample opens VMware VMCI device for guest-host communication",
		control:     "Disable VMCI in the VM configuration; deny opens of \\\\.\\vmci from the guest policy.",
		apis:        nil,
		needles:     []string{`\\.\vmci`, "vmci"},
	},
	{
		id: "EAGLE-ESC-202", name: "hgfs-share-device", severity: "critical",
		category:    "vm_escape",
		technique:   "T1611 escape to host (VMware hgfs transport)",
		description: "Sample accesses VMware host-guest filesystem share",
		control:     "Do not configure shared folders; remove vmhgfs from the guest image so the transport driver is absent.",
		apis:        nil,
		needles:     []string{`\\.\hgfs`, "vmhgfs", "hgfs", "vmware-host"},
	},
	{
		id: "EAGLE-ESC-203", name: "vboxsf-share-probe", severity: "critical",
		category:    "vm_escape",
		technique:   "T1611 escape to host (VirtualBox shared folders)",
		description: "Sample probes for VirtualBox shared folder transport",
		control:     "Leave VBox shared folders unconfigured and remove VBoxGuestExtensions transport surfaces the sample can drive.",
		apis:        nil,
		needles:     []string{"vboxsf", `\\vboxsvr`, `\\vboxsf`, "vboxtray", "vboxguestcontrol", "vboxservice"},
	},
	{
		id: "EAGLE-ESC-204", name: "ninep-virtiofs-mount-probe", severity: "high",
		category:    "vm_escape",
		technique:   "T1611 escape to host (9p / virtio-fs share)",
		description: "Sample probes for 9p or virtio-fs filesystem mounts",
		control:     "Do not attach 9p/virtiofs filesystems to analysis VMs; if required, export a read-only throwaway directory.",
		apis:        nil,
		needles:     []string{"virtiofs", "fstype=9p", "mount -t 9p", "/mnt/9", "v9fs", "/mnt/virtiofs", "virtio_fs"},
	},
	{
		id: "EAGLE-ESC-205", name: "vsock-channel", severity: "critical",
		category:    "vm_escape",
		technique:   "T1611 escape to host (vsock guest-host channel)",
		description: "Sample attempts to use vsock for guest-host communication",
		control:     "Disable the vsock device; firewall any guest-to-host AF_VSOCK socket from the hypervisor configuration.",
		apis:        nil,
		needles:     []string{"vsock", "af_vsock", "vmware/vsock", "/dev/vsock", "hv_sock", "AF_VSOCK"},
	},
	{
		id: "EAGLE-ESC-206", name: "com-port-iocontrol", severity: "high",
		category:    "vm_escape",
		technique:   "T1611 escape to host (serial-port escape channel)",
		description: "Sample uses serial port DeviceIoControl for host communication",
		control:     "Do not attach COM/serial ports to the analysis VM; serial channels have a history of host-side escape bugs.",
		apis:        []string{"deviceiocontrol"},
		needles:     []string{`\\.\com`, "serial", "tty", "serialport"},
	},
	{
		id: "EAGLE-ESC-207", name: "vmware-backdoor", severity: "critical",
		category:    "vm_escape",
		technique:   "T1611 escape to host (VMware backdoor interface)",
		description: "Sample accesses VMware backdoor I/O port for hypervisor communication",
		control:     "Disable the VMware backdoor device (backdoor.disable = TRUE); the magic port 0x5658 must be unreachable.",
		apis:        nil,
		needles:     []string{"backdoor", "0x5658", "vmwarebase", "vmmgr", "VMware Backdoor"},
	},
	{
		id: "EAGLE-ESC-208", name: "qga-channel", severity: "critical",
		category:    "vm_escape",
		technique:   "T1611 escape to host (QEMU guest-agent channel)",
		description: "Sample accesses QEMU guest agent for host command execution",
		control:     "Do not expose the qemu-ga virtio-serial channel to analysis guests; it executes host-side commands.",
		apis:        nil,
		needles:     []string{"qemu-ga", "qemu-guest-agent", "org.qemu.guest_agent", "virtio-serial", "org.qemu.guest_agent.0"},
	},
	{
		id: "EAGLE-ESC-209", name: "shared-clipboard-tool", severity: "high",
		category:    "vm_escape",
		technique:   "T1611 escape to host (shared clipboard transport)",
		description: "Sample uses shared clipboard for data exfiltration across VM boundary",
		control:     "Disable bidirectional clipboard/drag-and-drop in the VM configuration; clipboard transports cross the boundary.",
		apis:        nil,
		needles:     []string{"vmware-clipr", "vboxclipboard", "vmtoolsd", "vboxclipboardshared", "spice-vdagent"},
	},
	{
		id: "EAGLE-ESC-210", name: "hyper-v-integration-probe", severity: "high",
		category:    "vm_escape",
		technique:   "T1611 escape to host (Hyper-V integration services)",
		description: "Sample probes for Hyper-V integration services for host communication",
		control:     "Disable Hyper-V integration services in the analysis VM; KVP/Guest Service Interface crosses the boundary.",
		apis:        nil,
		needles:     []string{"vmguestlib", "hv_kvp", "hv_vss", "hv_fcopy", "vm Bustools", "Microsoft Hyper-V VSS"},
	},
	{
		id: "EAGLE-ESC-211", name: "xen-vchan-probe", severity: "high",
		category:    "vm_escape",
		technique:   "T1611 escape to host (Xen vchan channel)",
		description: "Sample probes for Xen virtual channel for guest-host communication",
		control:     "Disable Xen vchan in the VM configuration; the shared-memory channel crosses the hypervisor boundary.",
		apis:        nil,
		needles:     []string{"xen-vchan", "libxenvchan", "/dev/xen", "xenstore", "xenbus"},
	},
	{
		id: "EAGLE-ESC-212", name: "hypervisor-timing-escape", severity: "medium",
		category:    "vm_escape",
		technique:   "T1497 virtualization/sandbox evasion (hypervisor timing side-channel)",
		description: "Sample uses timing side-channels to detect hypervisor presence",
		control:     "Apply CPU pinning and disable nested virtualization; timing probes are logged but the side-channel is hard to fully close.",
		apis:        []string{"rdtsc", "queryperformancecounter"},
		needles:     []string{"vmexit", "vmcall", "hypervisor detection timing"},
	},

	// =================================================================
	// Category 3: Network escape (EAGLE-ESC-3xx)
	// =================================================================
	{
		id: "EAGLE-ESC-301", name: "arp-discovery", severity: "medium",
		category:    "network_escape",
		technique:   "T1016 network configuration discovery (bridge mapping)",
		description: "Sample uses ARP to map the virtual network topology",
		control:     "Keep the analysis segment flat and default-deny; ARP results cannot route anywhere outside the cage.",
		apis:        nil,
		needles:     []string{"arp -a", "arp.exe", "/proc/net/arp", "sendarp", "arping"},
	},
	{
		id: "EAGLE-ESC-302", name: "ttl-path-probe", severity: "medium",
		category:    "network_escape",
		technique:   "T1016 / T1202 indirect host identification (TTL probing)",
		description: "Sample uses TTL/traceroute to map the network path to the host",
		control:     "Terminate all guest traffic at the isolated gateway; TTL fingerprints of the host stack never leave the segment.",
		apis:        nil,
		needles:     []string{"traceroute", "tracert", "ttl=", "hop count"},
	},
	{
		id: "EAGLE-ESC-303", name: "bridge-gateway-scan", severity: "high",
		category:    "network_escape",
		technique:   "T1046 network service discovery (virtual gateway scan)",
		description: "Sample scans virtual gateway addresses to find escape routes",
		control:     "Sinkhole the bridge/gateway addresses (192.168.*.1, libvirt default 192.168.122.1) so scans hit a dead end.",
		apis:        nil,
		needles:     []string{"192.168.1.1", "192.168.0.1", "192.168.122.1", "10.0.0.1", "172.16.0.1"},
	},
	{
		id: "EAGLE-ESC-304", name: "metadata-endpoint", severity: "critical",
		category:    "network_escape",
		technique:   "T1552.005 instance metadata API (cloud escape path)",
		description: "Sample accesses cloud metadata endpoint to steal credentials",
		control:     "Sinkhole every metadata endpoint (see SinkholePolicy); metadata services hand out host credentials.",
		apis:        nil,
		needles: []string{"169.254.169.254", "169.254.170.2", "100.100.100.100",
			"fd00:ec2::254", "metadata.google.internal", "metadata.goog", "metadata.tencentyun.com",
			"metadata.azure", "169.254.169.253"},
	},
	{
		id: "EAGLE-ESC-305", name: "dns-tunnel-escape", severity: "critical",
		category:    "network_escape",
		technique:   "T1071.004 application layer protocol: DNS (data exfiltration)",
		description: "Sample encodes data in DNS queries for covert exfiltration",
		control:     "Inspect DNS traffic for anomalous query lengths and entropy; block DNS to non-approved resolvers.",
		apis:        []string{"dns_query", "getaddrinfo", "res_query"},
		needles:     []string{"dns tunnel", "iodine", "dnscat", "dns exfil", "txt record exfil"},
	},
	{
		id: "EAGLE-ESC-306", name: "icmp-tunnel-escape", severity: "critical",
		category:    "network_escape",
		technique:   "T1095 non-application layer protocol (ICMP tunnel)",
		description: "Sample uses ICMP packets to tunnel data out of the sandbox",
		control:     "Rate-limit and inspect ICMP traffic; block oversized ICMP packets at the analysis gateway.",
		apis:        []string{"icmp_send", "raw_socket", "wsasendto"},
		needles:     []string{"icmp tunnel", "ptunnel", "icmpsh", "ping tunnel", "icmp exfil"},
	},
	{
		id: "EAGLE-ESC-307", name: "http-tunnel-escape", severity: "high",
		category:    "network_escape",
		technique:   "T1071.001 application layer protocol: web (HTTP tunnel)",
		description: "Sample uses HTTP/HTTPS to tunnel non-web traffic out of sandbox",
		control:     "Proxy all HTTP(S) through a transparent proxy with deep inspection; block CONNECT to non-whitelisted hosts.",
		apis:        []string{"http_open", "winhttp", "internetopen", "wininet"},
		needles:     []string{"http tunnel", "httptunnel", "chisel", "corkscrew", "connect method"},
	},
	{
		id: "EAGLE-ESC-308", name: "port-knocking-escape", severity: "high",
		category:    "network_escape",
		technique:   "T1095 non-application layer protocol (port knocking sequence)",
		description: "Sample sends port knocking sequence to open a hidden channel",
		control:     "Default-deny all inbound; port knocking cannot open anything on the analysis gateway.",
		apis:        []string{"connect", "sendto", "wsasendto"},
		needles:     []string{"port knock", "knockd", "single packet auth"},
	},
	{
		id: "EAGLE-ESC-309", name: "reverse-dns-exfil", severity: "high",
		category:    "network_escape",
		technique:   "T1048 exfiltration over alternative protocol (DNS)",
		description: "Sample exfiltrates data via reverse DNS lookups",
		control:     "Block outbound DNS to non-approved resolvers; inspect DNS query patterns for data encoding.",
		apis:        []string{"dns_query", "gethostbyname"},
		needles:     []string{"reverse dns", "dns exfil", "subdomain exfil"},
	},

	// =================================================================
	// Category 4: Peripheral passthrough (EAGLE-ESC-4xx)
	// =================================================================
	{
		id: "EAGLE-ESC-401", name: "usb-passthrough-probe", severity: "high",
		category:    "peripheral_escape",
		technique:   "T1611 escape to host (USB passthrough surface)",
		description: "Sample probes for USB devices that bridge to the host",
		control:     "Never pass through USB controllers to analysis VMs; usbfs/vhci access is a host-boundary channel.",
		apis:        nil,
		needles:     []string{`\\.\usb`, "/dev/bus/usb", "usbfs", "usbip", "vhci", "usblp", "usbmon"},
	},
	{
		id: "EAGLE-ESC-402", name: "bluetooth-passthrough-probe", severity: "high",
		category:    "peripheral_escape",
		technique:   "T1611 escape to host (Bluetooth radio passthrough)",
		description: "Sample probes for Bluetooth devices that bridge to the host radio",
		control:     "Do not attach Bluetooth radios to the analysis guest; the radio stack runs on the host.",
		apis:        nil,
		needles:     []string{"bluetooth", "bthusb", "rfcomm", "hci0", "bluetoothctl"},
	},
	{
		id: "EAGLE-ESC-403", name: "gpu-compute-escape", severity: "medium",
		category:    "peripheral_escape",
		technique:   "T1611 escape to host (GPU compute side-channel)",
		description: "Sample uses GPU compute for side-channel or passthrough escape",
		control:     "Do not pass through GPU devices to analysis VMs; GPU drivers are a complex attack surface.",
		apis:        nil,
		needles:     []string{"cuda", "opencl", "vulkan", "dxgi", "nvidia-smi", "amd-smi"},
	},
	{
		id: "EAGLE-ESC-404", name: "sound-device-probe", severity: "low",
		category:    "peripheral_escape",
		technique:   "T1611 escape to host (audio device passthrough)",
		description: "Sample probes for audio devices that may bridge to host",
		control:     "Use emulated audio only; never pass through physical audio devices.",
		apis:        nil,
		needles:     []string{`\\.\wave`, "/dev/snd", "pulseaudio", "alsa", "directsound"},
	},

	// =================================================================
	// Category 5: Process injection escape (EAGLE-ESC-5xx)
	// =================================================================
	{
		id: "EAGLE-ESC-501", name: "remote-thread-injection", severity: "critical",
		category:    "process_injection",
		technique:   "T1055.001 DLL injection (remote thread)",
		description: "Sample injects code into another process via CreateRemoteThread",
		control:     "Run samples under restricted tokens; deny PROCESS_CREATE_THREAD to untrusted processes.",
		apis:        []string{"createremotethread", "ntcreatethreadex"},
		needles:     []string{"remotethread", "inject"},
	},
	{
		id: "EAGLE-ESC-502", name: "process-hollowing", severity: "critical",
		category:    "process_injection",
		technique:   "T1055.012 process hollowing",
		description: "Sample hollows a legitimate process to hide malicious code",
		control:     "Monitor NtUnmapViewOfSection + WriteProcessMemory patterns on suspended processes.",
		apis:        []string{"ntunmapviewofsection", "writeprocessmemory", "setthreadcontext", "resumethread"},
		needles:     []string{"hollow", "unmap", "process replace"},
	},
	{
		id: "EAGLE-ESC-503", name: "apc-injection", severity: "critical",
		category:    "process_injection",
		technique:   "T1055.004 APC injection (asynchronous procedure call)",
		description: "Sample uses APC to inject code into alertable threads",
		control:     "Monitor QueueUserAPC/NtQueueApcThread to remote processes.",
		apis:        []string{"queueuserapc", "ntqueueapcthread", "ntqueueapcthreadex"},
		needles:     []string{"apc", "alertable"},
	},
	{
		id: "EAGLE-ESC-504", name: "atom-bombing", severity: "critical",
		category:    "process_injection",
		technique:   "T1055 process injection (AtomBombing)",
		description: "Sample uses Windows Atom table for cross-process code injection",
		control:     "Monitor GlobalAddAtom + QueueUserAPC combinations targeting remote processes.",
		apis:        []string{"globaladdatom", "globalgetatom", "ntqueueapcthread"},
		needles:     []string{"atombomb", "atom inject"},
	},
	{
		id: "EAGLE-ESC-505", name: "earlybird-apc", severity: "critical",
		category:    "process_injection",
		technique:   "T1055.004 early bird APC injection",
		description: "Sample injects APC into suspended process before main thread starts",
		control:     "Monitor APC queueing to threads in CREATE_SUSPENDED processes.",
		apis:        []string{"ntqueueapcthread", "resumethread"},
		needles:     []string{"earlybird", "suspended apc"},
	},
	{
		id: "EAGLE-ESC-506", name: "propagate-misery", severity: "critical",
		category:    "process_injection",
		technique:   "T1055.005 inject into messenger service (propagate misery)",
		description: "Sample uses propagating infection pattern across processes",
		control:     "Monitor cross-process WriteProcessMemory + thread creation patterns.",
		apis:        []string{"writeprocessmemory", "createremotethread"},
		needles:     []string{"propagate", "infect", "cross-process"},
	},

	// =================================================================
	// Category 6: Privilege escalation escape (EAGLE-ESC-6xx)
	// =================================================================
	{
		id: "EAGLE-ESC-601", name: "token-impersonation", severity: "critical",
		category:    "privilege_escalation",
		technique:   "T1134.001 token impersonation / theft",
		description: "Sample steals or impersonates a higher-privilege token",
		control:     "Run samples under least-privilege tokens; monitor ImpersonateLoggedOnUser/DuplicateTokenEx.",
		apis:        []string{"impersonateloggedonuser", "duplicatetokenex", "setthreadtoken", "adjusttokenprivileges"},
		needles:     []string{"impersonate", "token steal", "sedebug"},
	},
	{
		id: "EAGLE-ESC-602", name: "named-pipe-impersonation", severity: "critical",
		category:    "privilege_escalation",
		technique:   "T1134.001 named pipe impersonation (juicy potato variant)",
		description: "Sample uses named pipe trick to escalate to SYSTEM",
		control:     "Restrict SeImpersonatePrivilege; monitor ConnectNamedPipe + ImpersonateNamedPipeClient patterns.",
		apis:        []string{"connectnamedpipe", "impersonatenamedpipeclient"},
		needles:     []string{"juicy", "potato", "pipe impersonate", "rpc impersonate"},
	},
	{
		id: "EAGLE-ESC-603", name: "service-permission-abuse", severity: "high",
		category:    "privilege_escalation",
		technique:   "T1574.011 service permission modification",
		description: "Sample modifies service permissions to escalate privileges",
		control:     "Audit service DACL modifications; restrict SERVICE_CHANGE_CONFIG to administrators.",
		apis:        []string{"changeserviceconfig", "setserviceobjectsecurity"},
		needles:     []string{"service modify", "binpath", "sc config"},
	},
	{
		id: "EAGLE-ESC-604", name: "scheduled-task-escalation", severity: "high",
		category:    "privilege_escalation",
		technique:   "T1053.005 scheduled task (privilege escalation via)",
		description: "Sample creates scheduled task running as SYSTEM to escalate",
		control:     "Monitor schtasks.exe /at.exe creation with elevated run levels.",
		apis:        []string{"schtasks", "at.exe", "itservice"},
		needles:     []string{"schtasks /create", "/ru system", "/rl highest", "at \\\\."},
	},
	{
		id: "EAGLE-ESC-605", name: "registry-run-key-escalation", severity: "high",
		category:    "privilege_escalation",
		technique:   "T1547.001 boot/logon autostart (registry run key)",
		description: "Sample writes to privileged registry run keys for persistence/escalation",
		control:     "Audit writes to HKLM\\...\\Run and HKLM\\...\\RunOnce; restrict to administrators.",
		apis:        []string{"regsetvalue", "regsetvalueex"},
		needles:     []string{`software\microsoft\windows\currentversion\run`, `currentversion\runonce`, `winlogon\shell`},
	},

	// =================================================================
	// Category 7: Kernel-surface escape (EAGLE-ESC-7xx)
	// =================================================================
	{
		id: "EAGLE-ESC-701", name: "driver-load-attempt", severity: "critical",
		category:    "kernel_escape",
		technique:   "T1547.006 kernel module (driver load for escape)",
		description: "Sample attempts to load a kernel driver for host escape",
		control:     "Enable HVCI/DSE; only Microsoft-signed drivers should load in the analysis VM.",
		apis:        []string{"ntloaddriver", "zwloaddriver", "sc create"},
		needles:     []string{"driver load", "kernel module", "insmod", "modprobe"},
	},
	{
		id: "EAGLE-ESC-702", name: "kernel-memory-read", severity: "critical",
		category:    "kernel_escape",
		technique:   "T1003 OS credential dumping (kernel memory read)",
		description: "Sample reads kernel memory to extract credentials or escape primitives",
		control:     "Restrict \\Device\\PhysicalMemory access; enable PPL on credential-holding processes.",
		apis:        []string{"ntopensection", "mapviewofsection"},
		needles:     []string{`\\device\physicalmemory`, "kernel read", "mimidrv"},
	},
	{
		id: "EAGLE-ESC-703", name: "hypervisor-interface-probe", severity: "critical",
		category:    "kernel_escape",
		technique:   "T1611 escape to host (hypervisor hypercall interface)",
		description: "Sample issues hypercalls to communicate with hypervisor directly",
		control:     "Restrict hypercall interface; monitor VMCALL/HYPERCALL instructions via hypervisor introspection.",
		apis:        nil,
		needles:     []string{"hypercall", "vmcall", "hvcall", "hypervisor interface"},
	},
	{
		id: "EAGLE-ESC-704", name: "alpc-port-escape", severity: "high",
		category:    "kernel_escape",
		technique:   "T1611 escape to host (ALPC port to privileged subsystem)",
		description: "Sample uses ALPC to communicate with privileged system processes",
		control:     "Audit ALPC connections to system processes; restrict to known-good port names.",
		apis:        []string{"ntalpcconnect", "ntalpcsend", "ntalpcmessage"},
		needles:     []string{"alpc", "\\rpc control", "lpc connect"},
	},

	// =================================================================
	// Category 8: Named pipe / credential escape (EAGLE-ESC-8xx)
	// =================================================================
	{
		id: "EAGLE-ESC-801", name: "credential-dump-escape", severity: "critical",
		category:    "credential_escape",
		technique:   "T1003.001 LSASS memory (credential dump for lateral escape)",
		description: "Sample dumps LSASS memory to obtain credentials for lateral movement",
		control:     "Enable PPL on LSASS; enable Credential Guard; monitor LSASS access from non-system processes.",
		apis:        []string{"openprocess", "readprocessmemory", "lsass"},
		needles:     []string{"lsass", "procdump", "mimikatz", "sekurlsa", "wdigest"},
	},
	{
		id: "EAGLE-ESC-802", name: "smb-named-pipe-escape", severity: "high",
		category:    "credential_escape",
		technique:   "T1021.002 SMB/Windows admin shares (lateral escape)",
		description: "Sample accesses SMB named pipes or admin shares for lateral escape",
		control:     "Block SMB to non-analysis hosts; monitor \\\\pipe\\ and \\\\admin$ access.",
		apis:        []string{"createnamedpipe", "netuse", "netapi"},
		needles:     []string{`\\pipe\`, `\\admin$`, `\\ipc$`, `net use`, "smb"},
	},
	{
		id: "EAGLE-ESC-803", name: "sam-database-access", severity: "critical",
		category:    "credential_escape",
		technique:   "T1003.002 SAM database (local credential extraction)",
		description: "Sample accesses SAM database for local credential extraction",
		control:     "Restrict SAM hive access to SYSTEM; monitor registry reads of SAM\\SAM.",
		apis:        []string{"regopenkey", "regqueryvalue"},
		needles:     []string{`sam\sam`, "sam.hiv", "ntds.dit", "secrets"},
	},
}

// DetectEscapeVectors scans a behavior-event stream for escape precursors and
// returns one EscapeFinding per matched catalog vector, ordered by vector id.
// It is a pure offline check: the guest never needs to trust the sample's
// cooperation.
//
// v3: now includes per-category scoring, confidence estimation, and
// multi-hit threshold support.
func DetectEscapeVectors(events []proto.BehaviorEvent) []EscapeFinding {
	evidence := make([][]string, len(escapeCatalog))
	seqs := make([][]int64, len(escapeCatalog))
	hitCounts := make([]int, len(escapeCatalog))

	for _, ev := range events {
		api := strings.ToLower(ev.API)
		hay := strings.ToLower(strings.Join(
			[]string{ev.Action, ev.Target, ev.Detail, ev.ProcessName}, " "))
		for i, v := range escapeCatalog {
			if !escapeAPIMatch(api, v.apis) {
				continue
			}
			if !escapeNeedleMatch(hay, v.needles) {
				continue
			}
			hitCounts[i]++
			evidence[i] = append(evidence[i], escapeEvidence(ev))
			seqs[i] = append(seqs[i], ev.Seq)
		}
	}

	var out []EscapeFinding
	for i, v := range escapeCatalog {
		minHits := v.minHits
		if minHits <= 0 {
			minHits = 1
		}
		if hitCounts[i] < minHits {
			continue
		}
		ev := evidence[i]
		if len(ev) > 12 {
			ev = ev[:12]
		}
		// Confidence scales with hit count, capped at 1.0
		confidence := float64(hitCounts[i]) / float64(minHits*3)
		if confidence > 1.0 {
			confidence = 1.0
		}
		if confidence < 0.1 {
			confidence = 0.1
		}
		out = append(out, EscapeFinding{
			VectorID:    v.id,
			Name:        v.name,
			Severity:    v.severity,
			Technique:   v.technique,
			Evidence:    ev,
			EventSeqs:   seqs[i],
			Control:     v.control,
			Category:    v.category,
			Confidence:  confidence,
			Description: v.description,
		})
	}
	return out
}

// EscapeVectorCount returns the total number of escape vectors in the catalog.
func EscapeVectorCount() int {
	return len(escapeCatalog)
}

// EscapeCategorySummary returns a map of category -> count of vectors.
func EscapeCategorySummary() map[string]int {
	m := make(map[string]int)
	for _, v := range escapeCatalog {
		m[v.category]++
	}
	return m
}

// EscapeSeveritySummary returns a map of severity -> count of vectors.
func EscapeSeveritySummary() map[string]int {
	m := make(map[string]int)
	for _, v := range escapeCatalog {
		m[v.severity]++
	}
	return m
}

func escapeAPIMatch(api string, apis []string) bool {
	if len(apis) == 0 {
		return true
	}
	for _, a := range apis {
		if api == a {
			return true
		}
	}
	return false
}

func escapeNeedleMatch(hay string, needles []string) bool {
	if len(needles) == 0 {
		return true
	}
	for _, n := range needles {
		if strings.Contains(hay, n) {
			return true
		}
	}
	return false
}

func escapeEvidence(ev proto.BehaviorEvent) string {
	target := ev.Target
	if len(target) > 120 {
		target = target[:120] + "..."
	}
	return fmt.Sprintf("seq %d: %s pid %d target=%q", ev.Seq, ev.API, ev.PID, target)
}
