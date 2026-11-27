// eagle_transport.cpp - original WinHTTP-based report uploader.
#define _WIN32_WINNT 0x0601
#include "eagle_transport.h"
#include "eagle_monitor.h"
#include "eagle_contain.h"
#include "eagle_guard.h"

#include <windows.h>
#include <winhttp.h>

#pragma comment(lib, "winhttp")

namespace eagle {

static std::wstring utf8_to_wstring(const std::string& s) {
    if (s.empty()) return std::wstring();
    int need = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(),
                                   nullptr, 0);
    if (need <= 0) return std::wstring();
    std::wstring out((size_t)need, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &out[0], need);
    return out;
}

bool UploadReport(const Config& cfg, const std::string& json) {
    SetReporting(false);  // do not record our own upload traffic

    // Containment: refuse to upload to any non-local/private endpoint so that
    // sample data can never be exfiltrated to a public host. Fail closed.
    if (!ValidateEgressTarget(cfg.server)) {
        SetReporting(true);
        return false;
    }

    // Anti-tamper: validate event-sequence continuity of the report we are
    // about to upload, then refuse any upload once the guard has detected
    // integrity tampering. A silenced or selectively patched stream must
    // never leave the guest as trusted data; the control plane flags the
    // missing stream via containment.Integrity().
    EagleGuardCheckReportSeqs(json);
    if (EagleIntegrityBreached()) {
        SetReporting(true);
        return false;
    }

    std::wstring server = utf8_to_wstring(cfg.server);
    URL_COMPONENTS uc{};
    wchar_t host[256] = {0};
    wchar_t path[512] = {0};
    uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = host;
    uc.dwHostNameLength = 255;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 511;
    uc.dwSchemeLength = 1;
    bool ok = false;

    if (!WinHttpCrackUrl(server.c_str(), (DWORD)server.size(), 0, &uc)) {
        SetReporting(true);
        return false;
    }

    HINTERNET hSess = WinHttpOpen(L"EagleSandboxAgent/1.0",
                                  WINHTTP_ACCESS_TYPE_NO_PROXY,
                                  WINHTTP_NO_PROXY_NAME,
                                  WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSess) {
        SetReporting(true);
        return false;
    }

    HINTERNET hConn = WinHttpConnect(hSess, host, uc.nPort, 0);
    if (!hConn) {
        WinHttpCloseHandle(hSess);
        SetReporting(true);
        return false;
    }

    std::wstring reqPath = (path[0] != L'\0') ? path : L"/api/v1/events";
    DWORD flags =
        (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET hReq = WinHttpOpenRequest(hConn, L"POST", reqPath.c_str(),
                                       nullptr, WINHTTP_NO_REFERER,
                                       WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!hReq) {
        WinHttpCloseHandle(hConn);
        WinHttpCloseHandle(hSess);
        SetReporting(true);
        return false;
    }

    std::wstring hdr = L"Content-Type: application/json";
    if (WinHttpSendRequest(hReq, hdr.c_str(), (DWORD)-1,
                           (LPVOID)json.data(), (DWORD)json.size(),
                           (DWORD)json.size(), 0)) {
        if (WinHttpReceiveResponse(hReq, nullptr)) {
            DWORD status = 0, sz = sizeof(status);
            WinHttpQueryHeaders(hReq,
                                WINHTTP_QUERY_STATUS_CODE |
                                    WINHTTP_QUERY_FLAG_NUMBER,
                                nullptr, &status, &sz, nullptr);
            ok = (status >= 200 && status < 300);
        }
    }

    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConn);
    WinHttpCloseHandle(hSess);
    SetReporting(true);
    return ok;
}

}  // namespace eagle
