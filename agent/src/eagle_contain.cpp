// eagle_contain.cpp - original containment (no-exfiltration) guard.
//
// IMPORTANT (compliance): this module is independently authored for
// EagleSandbox. It implements the same isolation checks as the control-plane
// package internal/containment (Go); nothing is copied from any third-party
// project. Its purpose is singular: make sure the agent cannot send collected
// behavior data to anything other than the operator's local/private control
// plane, and flag the guest-side escape surface (metadata endpoints,
// shared-folder transports) to the operator.
#define _WIN32_WINNT 0x0601
#include "eagle_contain.h"
#include "eagle_common.h"

#include <windows.h>
#include <winhttp.h>

#include <cctype>
#include <cstring>

namespace eagle {
namespace {

// asciiLower lower-cases an ASCII string in place (host names are compared
// case-insensitively).
std::wstring asciiLower(const std::wstring& s) {
    std::wstring out = s;
    for (auto& c : out) c = (wchar_t)towlower(c);
    return out;
}

// isLocalOrPrivate reports whether a host string refers to loopback, an
// RFC 1918 private network, or a link-local address (the analysis segment).
// The rules are aligned with the Go side (net.IP IsLoopback/IsPrivate/
// IsLinkLocalUnicast plus ".local"): a public hostname cannot be safely
// resolved inside the guest, so any non-obvious name is rejected by default.
bool isLocalOrPrivate(const std::wstring& hostRaw) {
    if (hostRaw.empty()) return false;  // fail closed
    std::wstring h = asciiLower(hostRaw);
    if (h == L"localhost" || h == L"::1" || h == L"127.0.0.1") {
        return true;
    }
    // mDNS-style local names.
    if (h.size() >= 6 && h.compare(h.size() - 6, 6, L".local") == 0) {
        return true;
    }
    auto starts = [&](const wchar_t* pre) -> bool {
        return h.compare(0, wcslen(pre), pre) == 0;
    };
    // Loopback + RFC 1918.
    if (starts(L"127.") || starts(L"10.") || starts(L"192.168.")) {
        return true;
    }
    for (int i = 16; i <= 31; ++i) {
        wchar_t pre[12];
        swprintf(pre, 12, L"172.%d.", i);
        if (starts(pre)) return true;
    }
    // Link-local (169.254.0.0/16, fe80::/10). Known metadata endpoints are
    // rejected earlier by ValidateEgressTarget, so the remaining link-local
    // space is treated as "inside the segment" exactly like the Go side.
    if (starts(L"169.254.") || starts(L"fe80")) {
        return true;
    }
    return false;
}

// stripHostBrackets removes IPv6 literal brackets and any :port suffix so a
// host can be compared against the deny list.
std::string stripHost(const std::string& in) {
    std::string h = in;
    if (!h.empty() && h[0] == '[') {
        size_t close = h.find(']');
        if (close != std::string::npos) h = h.substr(1, close - 1);
    } else {
        size_t colon = h.rfind(':');
        if (colon != std::string::npos) {
            bool numeric = colon + 1 < h.size();
            for (size_t i = colon + 1; i < h.size(); ++i) {
                if (!std::isdigit(static_cast<unsigned char>(h[i]))) {
                    numeric = false;
                    break;
                }
            }
            if (numeric) h = h.substr(0, colon);
        }
    }
    for (auto& c : h) c = (char)tolower((unsigned char)c);
    return h;
}

}  // namespace

std::vector<std::string> MetadataEndpoints() {
    // Must stay identical to containment.MetadataEndpoints() on the Go side.
    return {
        "169.254.169.254",  // AWS / OpenStack / GCE-compatible IMDS
        "169.254.170.2",    // ECS task metadata
        "100.100.100.100",  // Alibaba Cloud IMDS
        "fd00:ec2::254",    // AWS IPv6 IMDS
        "metadata.google.internal",
        "metadata.goog",
        "metadata.tencentyun.com",
    };
}

bool IsMetadataEndpoint(const std::string& host) {
    std::string h = stripHost(host);
    if (h.empty()) return false;
    for (const std::string& m : MetadataEndpoints()) {
        if (h == m) return true;
    }
    return false;
}

std::vector<std::string> DetectSharedMounts() {
    std::vector<std::string> hits;

    // Shared-folder transports that physically bridge guest to host. The
    // Linux-style paths simply do not exist on a Windows guest (the probe
    // fails closed); they are kept so the same source can be compiled into a
    // Linux analysis helper unchanged.
    static const wchar_t* kPaths[] = {
        L"\\\\.\\hgfs",                       // VMware hgfs miniport device
        L"\\\\vmware-host\\Shared Folders",   // VMware shared-folder UNC root
        L"\\\\vboxsvr\\",                     // VirtualBox shared-folder provider
        L"\\\\vboxsf\\",                      // VBoxSF redirector alias
        L"\\\\.\\VBoxTrayIPC",                // VBoxTray IPC channel
        L"/mnt/hgfs",                         // Linux guest: VMware hgfs mount
        L"/media/sf_",                        // Linux guest: VirtualBox share
        L"/mnt/vboxsf",                       // Linux guest: VBoxSF mount
        L"/mnt/9p",                           // Linux guest: 9p (QEMU -fsdev)
        L"/mnt/virtiofs",                     // Linux guest: virtio-fs mount
        L"/srv/virtiofs",                     // Linux guest: virtio-fs mount
    };
    for (const wchar_t* p : kPaths) {
        if (GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES) {
            hits.push_back(wstring_to_utf8(p));
        }
    }

    // Environment variables that reveal a container / WSL boundary between
    // the "machine" the sample sees and its real host.
    static const wchar_t* kEnv[] = {
        L"WSL_DISTRO_NAME",
        L"WSL_INTEROP",
        L"container",  // systemd-nspawn / LXC / Docker set this
    };
    wchar_t buf[4] = {0};
    for (const wchar_t* e : kEnv) {
        if (GetEnvironmentVariableW(e, buf, 4) > 0) {
            hits.push_back("$" + wstring_to_utf8(e));
        }
    }
    return hits;
}

std::string SanitizeServerHost(const std::string& server) {
    std::wstring wserver;
    int need = MultiByteToWideChar(CP_UTF8, 0, server.c_str(), (int)server.size(),
                                   nullptr, 0);
    if (need <= 0) return "";
    wserver.resize((size_t)need, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, server.c_str(), (int)server.size(),
                        &wserver[0], need);

    URL_COMPONENTS uc{};
    wchar_t host[256] = {0};
    uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = host;
    uc.dwHostNameLength = 255;
    uc.dwSchemeLength = 1;
    if (!WinHttpCrackUrl(wserver.c_str(), (DWORD)wserver.size(), 0, &uc) ||
        uc.dwHostNameLength == 0) {
        return "";
    }
    // uc.lpszHostName may not be NUL-terminated; build a safe string.
    std::wstring whost(host, uc.dwHostNameLength);
    int blen = WideCharToMultiByte(CP_UTF8, 0, whost.c_str(), (int)whost.size(),
                                   nullptr, 0, nullptr, nullptr);
    if (blen <= 0) return "";
    std::string out((size_t)blen, '\0');
    WideCharToMultiByte(CP_UTF8, 0, whost.c_str(), (int)whost.size(), &out[0],
                        blen, nullptr, nullptr);
    return out;
}

bool ValidateEgressTarget(const std::string& server) {
    std::wstring wserver;
    int need = MultiByteToWideChar(CP_UTF8, 0, server.c_str(), (int)server.size(),
                                   nullptr, 0);
    if (need <= 0) return false;
    wserver.resize((size_t)need, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, server.c_str(), (int)server.size(),
                        &wserver[0], need);

    URL_COMPONENTS uc{};
    wchar_t host[256] = {0};
    uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = host;
    uc.dwHostNameLength = 255;
    uc.dwSchemeLength = 1;
    if (!WinHttpCrackUrl(wserver.c_str(), (DWORD)wserver.size(), 0, &uc)) {
        return false;  // cannot validate -> reject (fail-closed)
    }
    if (uc.nScheme != INTERNET_SCHEME_HTTP &&
        uc.nScheme != INTERNET_SCHEME_HTTPS) {
        return false;
    }
    std::wstring whost(host, uc.dwHostNameLength);
    std::string hostUtf8 = wstring_to_utf8(whost);
    // Metadata endpoints live in link-local / ULA space that the private-host
    // check would otherwise accept; they hand out host credentials (IMDS) and
    // are sinkholed by the containment policy. Checked first: fail closed.
    if (IsMetadataEndpoint(hostUtf8)) {
        return false;
    }
    return isLocalOrPrivate(whost);
}

}  // namespace eagle
