// eagle_monitor.cpp - original behavioral monitoring for EagleSandbox.
//
// ORIGINAL CODE. Each handler records a concise, structured event and then
// forwards to the real API. File paths are recovered by tracking handle -> path
// associations established at CreateFile time, and WinHTTP URLs by tracking
// connect/request handle associations. This is independently designed logic.
#define _WIN32_WINNT 0x0601
// Include winsock2.h before windows.h to satisfy the MinGW header ordering.
#include <winsock2.h>
#include "eagle_monitor.h"
#include "eagle_hook.h"
#include "eagle_attack.h"
#include "eagle_guard.h"

#include <atomic>
#include <cstdio>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include <windows.h>
#include <tlhelp32.h>
#include <shellapi.h>
#include <winhttp.h>
#include <urlmon.h>
#include <ws2tcpip.h>

// wininet.h and winhttp.h conflict in the same translation unit under MinGW,
// so we avoid including wininet.h and forward-declare the single wininet
// routine the agent hooks. HINTERNET is provided by winhttp.h above.
extern "C" HINTERNET WINAPI InternetOpenUrlW(HINTERNET hInternet,
                                            LPCWSTR lpszUrl,
                                            LPCWSTR lpszHeaders,
                                            DWORD dwHeadersLength,
                                            DWORD dwFlags);

#pragma comment(lib, "winhttp")
#pragma comment(lib, "urlmon")
#pragma comment(lib, "ws2_32")
#pragma comment(lib, "advapi32")
#pragma comment(lib, "psapi")

namespace eagle {

// --- global state ----------------------------------------------------------
static std::mutex g_events_mu;
static std::vector<Event> g_events;
static std::atomic<int64_t> g_seq{0};
static std::atomic<bool> g_reporting{true};

static uint32_t g_pid = 0;
static uint32_t g_ppid = 0;
static std::string g_pname;

// Injected configuration (task/agent identifiers), populated by ApplyConfig().
extern std::string g_config_task_id;
extern std::string g_config_agent_id;

// handle -> path (for file APIs that only receive a handle)
static std::mutex g_handles_mu;
static std::unordered_map<HANDLE, std::wstring> g_handle_paths;
// WinHTTP request handle -> reconstructed URL
static std::mutex g_http_mu;
static std::unordered_map<HINTERNET, std::wstring> g_http_url;

// --- helpers ---------------------------------------------------------------
static int64_t now_micros() {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t v = (uint64_t(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    // 100-ns intervals since 1601-01-01 -> microseconds since 1970-01-01
    return static_cast<int64_t>((v - 116444736000000000ULL) / 10ULL);
}

static void fill_common(Event& e) {
    e.seq = ++g_seq;
    e.ts = now_micros();
    e.pid = g_pid;
    e.ppid = g_ppid;
    e.pname = g_pname;
}

static uint32_t get_parent_pid() {
    uint32_t ppid = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32 pe{};
    pe.dwSize = sizeof(pe);
    if (Process32First(snap, &pe)) {
        do {
            if (pe.th32ProcessID == g_pid) {
                ppid = pe.th32ParentProcessID;
                break;
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return ppid;
}

static std::string base_name(const wchar_t* path) {
    std::wstring p(path);
    size_t s = p.find_last_of(L"\\/");
    if (s == std::wstring::npos) return wstring_to_utf8(p);
    return wstring_to_utf8(p.substr(s + 1));
}

void SetReporting(bool on) { g_reporting.store(on); }

void Emit(const Event& e) {
    if (!g_reporting.load()) return;
    std::lock_guard<std::mutex> lk(g_events_mu);
    g_events.push_back(e);
}

void ClearBuffer() {
    std::lock_guard<std::mutex> lk(g_events_mu);
    g_events.clear();
}

size_t BufferedCount() {
    std::lock_guard<std::mutex> lk(g_events_mu);
    return g_events.size();
}

bool HasBuffered() { return BufferedCount() > 0; }

static void json_escape(std::string& out, const std::string& s) {
    out.push_back('"');
    for (char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x",
                             static_cast<unsigned char>(c));
                    out += buf;
                } else {
                    out.push_back(c);
                }
        }
    }
    out.push_back('"');
}

std::string SerializeEvents() {
    std::lock_guard<std::mutex> lk(g_events_mu);
    std::string out;
    out += "{\"task_id\":\"";
    // task id is injected by main via SetConfig; we expose it through config.
    out += g_config_task_id;
    out += "\",\"agent_id\":\"";
    out += g_config_agent_id;
    out += "\",\"hostname\":\"";
    char host[256] = {0};
    DWORD hs = sizeof(host);
    if (GetComputerNameA(host, &hs)) json_escape(out, host);
    else out += "unknown";
    out += "\",\"os\":\"windows\"";
    out += ",\"started_at\":0,\"finished_at\":0";
    out += ",\"events\":[";
    for (size_t i = 0; i < g_events.size(); ++i) {
        const Event& e = g_events[i];
        if (i) out += ",";
        out += "{\"seq\":";
        out += std::to_string(e.seq);
        out += ",\"ts\":";
        out += std::to_string(e.ts);
        out += ",\"cat\":";
        json_escape(out, category_to_str(e.category));
        out += ",\"api\":";
        json_escape(out, e.api);
        out += ",\"pid\":";
        out += std::to_string(e.pid);
        out += ",\"ppid\":";
        out += std::to_string(e.ppid);
        out += ",\"pname\":";
        json_escape(out, e.pname);
        out += ",\"action\":";
        json_escape(out, e.action);
        out += ",\"target\":";
        json_escape(out, e.target);
        out += ",\"detail\":";
        json_escape(out, e.detail);
        out += ",\"ok\":";
        out += e.ok ? "true" : "false";
        // MITRE ATT&CK technique tag (clean-room mapping, see eagle_attack.cpp)
        std::string tid = TechniqueFor(e.api.c_str(),
                                       category_to_str(e.category),
                                       e.action.c_str(),
                                       e.target.c_str(),
                                       e.detail.c_str());
        out += ",\"tid\":";
        if (tid.empty()) {
            out += "\"\"";
        } else {
            json_escape(out, tid.c_str());
        }
        out += "}";
    }
    out += "]}";
    return out;
}

// config strings (defined once here; declared extern above)
std::string g_config_task_id = "unknown";
std::string g_config_agent_id = "eagle-agent";

void ApplyConfig(const Config& cfg) {
    g_config_task_id = cfg.task_id;
    g_config_agent_id = cfg.agent_id;
}

// --- original pointers (filled by hooks) -----------------------------------
#define DECL(ret, name, args) \
    typedef ret(WINAPI* name##_t) args; static name##_t g_orig_##name = nullptr;

DECL(BOOL, CreateProcessW,
     (LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL,
      DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION))
DECL(UINT, WinExec, (LPCSTR, UINT))
DECL(HINSTANCE, ShellExecuteW,
     (HWND, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, INT))
DECL(HMODULE, LoadLibraryW, (LPCWSTR))
DECL(HANDLE, CreateFileW,
     (LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE))
DECL(BOOL, WriteFile,
     (HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED))
DECL(BOOL, ReadFile,
     (HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED))
DECL(BOOL, DeleteFileW, (LPCWSTR))
DECL(BOOL, MoveFileW, (LPCWSTR, LPCWSTR))
DECL(LSTATUS, RegSetValueExW,
     (HKEY, LPCWSTR, DWORD, DWORD, const BYTE*, DWORD))
DECL(LSTATUS, RegCreateKeyExW,
     (HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, REGSAM, LPSECURITY_ATTRIBUTES,
      PHKEY, LPDWORD))
DECL(HRESULT, URLDownloadToFileW,
     (LPUNKNOWN, LPCWSTR, LPCWSTR, DWORD, LPBINDSTATUSCALLBACK))
DECL(HINTERNET, InternetOpenUrlW,
     (HINTERNET, LPCWSTR, LPCWSTR, DWORD, DWORD))
DECL(SOCKET, connect, (SOCKET, const sockaddr*, int))
DECL(HINTERNET, WinHttpConnect,
     (HINTERNET, LPCWSTR, INTERNET_PORT, DWORD))
DECL(HINTERNET, WinHttpOpenRequest,
     (HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR*, DWORD, DWORD_PTR))
DECL(BOOL, WinHttpSendRequest,
     (HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR))
DECL(LPVOID, VirtualAllocEx, (HANDLE, LPVOID, SIZE_T, DWORD, DWORD))
DECL(BOOL, WriteProcessMemory,
     (HANDLE, LPVOID, LPCVOID, SIZE_T, SIZE_T*))
DECL(HANDLE, OpenProcess, (DWORD, BOOL, DWORD))
DECL(HANDLE, CreateRemoteThread,
     (HANDLE, LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID,
      DWORD, LPDWORD))
DECL(HANDLE, CreateRemoteThreadEx,
     (HANDLE, LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID,
      DWORD, LPPROC_THREAD_ATTRIBUTE_LIST, LPDWORD))
DECL(HANDLE, CreateThread,
     (LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID, DWORD,
      LPDWORD))
DECL(DWORD, ResumeThread, (HANDLE))
DECL(HANDLE, CreateMutexW, (LPSECURITY_ATTRIBUTES, BOOL, LPCWSTR))
DECL(SC_HANDLE, CreateServiceW,
     (SC_HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD, LPCWSTR,
      LPCWSTR, LPDWORD, LPCWSTR, LPCWSTR, LPCWSTR))
DECL(SC_HANDLE, OpenSCManagerW, (LPCWSTR, LPCWSTR, DWORD))

// --- handlers --------------------------------------------------------------
static void record_process_create(LPCWSTR cmdline, DWORD childPid) {
    Event e;
    e.category = Category::Process;
    e.api = "CreateProcessW";
    e.action = "create";
    e.target = (cmdline && *cmdline) ? wstring_to_utf8(cmdline) : "";
    e.detail = "child_pid=" + std::to_string(childPid);
    e.ok = true;
    fill_common(e);
    Emit(e);
}

BOOL WINAPI MyCreateProcessW(LPCWSTR a, LPWSTR b, LPSECURITY_ATTRIBUTES c,
                            LPSECURITY_ATTRIBUTES d, BOOL e, DWORD f, LPVOID g,
                            LPCWSTR h, LPSTARTUPINFOW i,
                            LPPROCESS_INFORMATION j) {
    BOOL r = g_orig_CreateProcessW(a, b, c, d, e, f, g, h, i, j);
    if (r && j) record_process_create(b ? b : a, j->dwProcessId);
    return r;
}

UINT WINAPI MyWinExec(LPCSTR cmd, UINT show) {
    UINT r = g_orig_WinExec(cmd, show);
    if (r > 31) {
        Event e;
        e.category = Category::Process;
        e.api = "WinExec";
        e.action = "create";
        e.target = cmd ? cmd : "";
        e.detail = "show=" + std::to_string(show);
        fill_common(e);
        Emit(e);
    }
    return r;
}

HINSTANCE WINAPI MyShellExecuteW(HWND w, LPCWSTR o, LPCWSTR f, LPCWSTR p,
                                LPCWSTR d, INT n) {
    HINSTANCE r = g_orig_ShellExecuteW(w, o, f, p, d, n);
    Event e;
    e.category = Category::Process;
    e.api = "ShellExecuteW";
    e.action = "create";
    e.target = (f && *f) ? wstring_to_utf8(f) : "";
    e.detail = (p && *p) ? wstring_to_utf8(p) : "";
    e.ok = reinterpret_cast<INT_PTR>(r) > 32;
    fill_common(e);
    Emit(e);
    return r;
}

HMODULE WINAPI MyLoadLibraryW(LPCWSTR name) {
    HMODULE r = g_orig_LoadLibraryW(name);
    Event e;
    e.category = Category::Module;
    e.api = "LoadLibraryW";
    e.action = "load";
    e.target = name ? wstring_to_utf8(name) : "";
    e.ok = r != nullptr;
    fill_common(e);
    Emit(e);
    return r;
}

HANDLE WINAPI MyCreateFileW(LPCWSTR name, DWORD access, DWORD share,
                           LPSECURITY_ATTRIBUTES sa, DWORD disp, DWORD flags,
                           HANDLE tpl) {
    HANDLE r = g_orig_CreateFileW(name, access, share, sa, disp, flags, tpl);
    if (name) {
        std::lock_guard<std::mutex> lk(g_handles_mu);
        if (r != INVALID_HANDLE_VALUE)
            g_handle_paths[r] = name;
        else
            g_handle_paths[r] = name;  // record even on failure target
    }
    Event e;
    e.category = Category::File;
    e.api = "CreateFileW";
    e.action = (disp == CREATE_NEW || disp == OPEN_ALWAYS || disp == CREATE_ALWAYS)
                   ? "create"
                   : "open";
    e.target = name ? wstring_to_utf8(name) : "";
    e.ok = r != INVALID_HANDLE_VALUE;
    fill_common(e);
    Emit(e);
    return r;
}

static std::string path_of_handle(HANDLE h) {
    std::lock_guard<std::mutex> lk(g_handles_mu);
    auto it = g_handle_paths.find(h);
    return it == g_handle_paths.end() ? "" : wstring_to_utf8(it->second);
}

BOOL WINAPI MyWriteFile(HANDLE h, LPCVOID buf, DWORD n, LPDWORD w,
                       LPOVERLAPPED ov) {
    BOOL r = g_orig_WriteFile(h, buf, n, w, ov);
    Event e;
    e.category = Category::File;
    e.api = "WriteFile";
    e.action = "write";
    e.target = path_of_handle(h);
    e.detail = "bytes=" + std::to_string(n);
    e.ok = r != 0;
    fill_common(e);
    Emit(e);
    return r;
}

BOOL WINAPI MyReadFile(HANDLE h, LPVOID buf, DWORD n, LPDWORD w,
                      LPOVERLAPPED ov) {
    BOOL r = g_orig_ReadFile(h, buf, n, w, ov);
    Event e;
    e.category = Category::File;
    e.api = "ReadFile";
    e.action = "read";
    e.target = path_of_handle(h);
    e.detail = "bytes=" + std::to_string(n);
    e.ok = r != 0;
    fill_common(e);
    Emit(e);
    return r;
}

BOOL WINAPI MyDeleteFileW(LPCWSTR name) {
    BOOL r = g_orig_DeleteFileW(name);
    Event e;
    e.category = Category::File;
    e.api = "DeleteFileW";
    e.action = "delete";
    e.target = name ? wstring_to_utf8(name) : "";
    e.ok = r != 0;
    fill_common(e);
    Emit(e);
    return r;
}

BOOL WINAPI MyMoveFileW(LPCWSTR from, LPCWSTR to) {
    BOOL r = g_orig_MoveFileW(from, to);
    Event e;
    e.category = Category::File;
    e.api = "MoveFileW";
    e.action = "move";
    e.target = (from ? wstring_to_utf8(from) : "") + " -> " +
               (to ? wstring_to_utf8(to) : "");
    e.ok = r != 0;
    fill_common(e);
    Emit(e);
    return r;
}

static void record_reg(LPCWSTR key, LPCWSTR val, bool create) {
    Event e;
    e.category = Category::Registry;
    e.api = create ? "RegCreateKeyExW" : "RegSetValueExW";
    e.action = create ? "createkey" : "setvalue";
    e.target = key ? wstring_to_utf8(key) : "";
    e.detail = val ? wstring_to_utf8(val) : "";
    fill_common(e);
    Emit(e);
}

LSTATUS WINAPI MyRegSetValueExW(HKEY k, LPCWSTR v, DWORD r, DWORD t,
                               const BYTE* d, DWORD s) {
    LSTATUS st = g_orig_RegSetValueExW(k, v, r, t, d, s);
    // Best-effort key name from the hive; callers usually precede with open.
    Event e;
    e.category = Category::Registry;
    e.api = "RegSetValueExW";
    e.action = "setvalue";
    e.target = v ? wstring_to_utf8(v) : "";
    e.detail = "type=" + std::to_string(t) + " bytes=" + std::to_string(s);
    e.ok = st == ERROR_SUCCESS;
    fill_common(e);
    Emit(e);
    return st;
}

LSTATUS WINAPI MyRegCreateKeyExW(HKEY k, LPCWSTR sub, DWORD opt, LPWSTR cls,
                                DWORD opt2, REGSAM sam, LPSECURITY_ATTRIBUTES sa,
                                PHKEY out, LPDWORD disp) {
    LSTATUS st = g_orig_RegCreateKeyExW(k, sub, opt, cls, opt2, sam, sa, out,
                                       disp);
    Event e;
    e.category = Category::Registry;
    e.api = "RegCreateKeyExW";
    e.action = "createkey";
    e.target = sub ? wstring_to_utf8(sub) : "";
    e.ok = st == ERROR_SUCCESS;
    fill_common(e);
    Emit(e);
    return st;
}

HRESULT WINAPI MyURLDownloadToFileW(LPUNKNOWN a, LPCWSTR url, LPCWSTR file,
                                   DWORD b, LPBINDSTATUSCALLBACK c) {
    HRESULT hr = g_orig_URLDownloadToFileW(a, url, file, b, c);
    Event e;
    e.category = Category::Network;
    e.api = "URLDownloadToFileW";
    e.action = "download";
    e.target = url ? wstring_to_utf8(url) : "";
    e.detail = file ? wstring_to_utf8(file) : "";
    e.ok = SUCCEEDED(hr);
    fill_common(e);
    Emit(e);
    return hr;
}

HINTERNET WINAPI MyInternetOpenUrlW(HINTERNET h, LPCWSTR url, LPCWSTR hd,
                                   DWORD opt, DWORD fl) {
    HINTERNET r = g_orig_InternetOpenUrlW(h, url, hd, opt, fl);
    Event e;
    e.category = Category::Network;
    e.api = "InternetOpenUrlW";
    e.action = "request";
    e.target = url ? wstring_to_utf8(url) : "";
    e.ok = r != nullptr;
    fill_common(e);
    Emit(e);
    return r;
}

SOCKET WINAPI Myconnect(SOCKET s, const sockaddr* addr, int len) {
    SOCKET r = g_orig_connect(s, addr, len);
    std::string target;
    if (addr && addr->sa_family == AF_INET) {
        sockaddr_in sin;
        memcpy(&sin, addr, sizeof(sin));
        char buf[64];
        inet_ntop(AF_INET, &sin.sin_addr, buf, sizeof(buf));
        target = std::string(buf) + ":" + std::to_string(ntohs(sin.sin_port));
    }
    Event e;
    e.category = Category::Network;
    e.api = "connect";
    e.action = "connect";
    e.target = target;
    e.ok = r != SOCKET_ERROR;
    fill_common(e);
    Emit(e);
    return r;
}

HINTERNET WINAPI MyWinHttpConnect(HINTERNET h, LPCWSTR host, INTERNET_PORT p,
                                 DWORD fl) {
    HINTERNET r = g_orig_WinHttpConnect(h, host, p, fl);
    if (r) {
        std::lock_guard<std::mutex> lk(g_http_mu);
        g_http_url[r] = (host ? std::wstring(host) : L"") + L":" +
                        std::to_wstring(p);
    }
    return r;
}

HINTERNET WINAPI MyWinHttpOpenRequest(HINTERNET h, LPCWSTR verb,
                                     LPCWSTR obj, LPCWSTR ver, LPCWSTR ref,
                                     LPCWSTR* acc, DWORD fl, DWORD_PTR ctx) {
    HINTERNET r = g_orig_WinHttpOpenRequest(h, verb, obj, ver, ref, acc, fl,
                                           ctx);
    if (r) {
        std::lock_guard<std::mutex> lk(g_http_mu);
        std::wstring host;
        // find the connect handle that owns this request
        // (parent relationship is indirect; store under request for simplicity)
        auto base = g_http_url.find(h);
        if (base != g_http_url.end()) host = base->second;
        g_http_url[r] = host + (obj ? std::wstring(L"/") + obj : L"");
    }
    return r;
}

BOOL WINAPI MyWinHttpSendRequest(HINTERNET h, LPCWSTR hd, DWORD hl, LPVOID body,
                                DWORD bl, DWORD tl, DWORD_PTR ctx) {
    BOOL r = g_orig_WinHttpSendRequest(h, hd, hl, body, bl, tl, ctx);
    std::wstring url;
    {
        std::lock_guard<std::mutex> lk(g_http_mu);
        auto it = g_http_url.find(h);
        if (it != g_http_url.end()) url = it->second;
    }
    Event e;
    e.category = Category::Network;
    e.api = "WinHttpSendRequest";
    e.action = "request";
    e.target = wstring_to_utf8(url);
    e.ok = r != 0;
    fill_common(e);
    Emit(e);
    return r;
}

LPVOID WINAPI MyVirtualAllocEx(HANDLE h, LPVOID a, SIZE_T s, DWORD t, DWORD p) {
    LPVOID r = g_orig_VirtualAllocEx(h, a, s, t, p);
    Event e;
    e.category = Category::Memory;
    e.api = "VirtualAllocEx";
    e.action = "alloc";
    e.target = "target_pid=" + std::to_string(GetProcessId(h));
    e.detail = "size=" + std::to_string(s) + " prot=" + std::to_string(p);
    e.ok = r != nullptr;
    fill_common(e);
    Emit(e);
    return r;
}

BOOL WINAPI MyWriteProcessMemory(HANDLE h, LPVOID a, LPCVOID b, SIZE_T s,
                                SIZE_T* w) {
    BOOL r = g_orig_WriteProcessMemory(h, a, b, s, w);
    Event e;
    e.category = Category::Memory;
    e.api = "WriteProcessMemory";
    e.action = "writemem";
    e.target = "target_pid=" + std::to_string(GetProcessId(h));
    e.detail = "bytes=" + std::to_string(s);
    e.ok = r != 0;
    fill_common(e);
    Emit(e);
    return r;
}

HANDLE WINAPI MyOpenProcess(DWORD acc, BOOL inh, DWORD pid) {
    HANDLE r = g_orig_OpenProcess(acc, inh, pid);
    Event e;
    e.category = Category::Process;
    e.api = "OpenProcess";
    e.action = "open";
    e.target = "target_pid=" + std::to_string(pid);
    e.detail = "access=0x" + std::to_string(acc);
    e.ok = r != nullptr;
    fill_common(e);
    Emit(e);
    return r;
}

static void record_remote_thread(HANDLE proc, DWORD tid, bool ex) {
    Event e;
    e.category = Category::Thread;
    e.api = ex ? "CreateRemoteThreadEx" : "CreateRemoteThread";
    e.action = "createremotethread";
    e.target = "target_pid=" + std::to_string(GetProcessId(proc));
    e.detail = "tid=" + std::to_string(tid);
    fill_common(e);
    Emit(e);
}

HANDLE WINAPI MyCreateRemoteThread(HANDLE p, LPSECURITY_ATTRIBUTES a, SIZE_T s,
                                  LPTHREAD_START_ROUTINE f, LPVOID arg, DWORD fl,
                                  LPDWORD tid) {
    HANDLE r = g_orig_CreateRemoteThread(p, a, s, f, arg, fl, tid);
    if (r) record_remote_thread(p, tid ? *tid : 0, false);
    return r;
}

HANDLE WINAPI MyCreateRemoteThreadEx(HANDLE p, LPSECURITY_ATTRIBUTES a,
                                    SIZE_T s, LPTHREAD_START_ROUTINE f,
                                    LPVOID arg, DWORD fl,
                                    LPPROC_THREAD_ATTRIBUTE_LIST l, LPDWORD tid) {
    HANDLE r = g_orig_CreateRemoteThreadEx(p, a, s, f, arg, fl, l, tid);
    if (r) record_remote_thread(p, tid ? *tid : 0, true);
    return r;
}

HANDLE WINAPI MyCreateThread(LPSECURITY_ATTRIBUTES a, SIZE_T s,
                            LPTHREAD_START_ROUTINE f, LPVOID arg, DWORD fl,
                            LPDWORD tid) {
    HANDLE r = g_orig_CreateThread(a, s, f, arg, fl, tid);
    Event e;
    e.category = Category::Thread;
    e.api = "CreateThread";
    e.action = "createthread";
    e.detail = "tid=" + std::to_string(tid ? *tid : 0);
    e.ok = r != nullptr;
    fill_common(e);
    Emit(e);
    return r;
}

DWORD WINAPI MyResumeThread(HANDLE h) {
    DWORD r = g_orig_ResumeThread(h);
    Event e;
    e.category = Category::Thread;
    e.api = "ResumeThread";
    e.action = "resume";
    e.ok = r != static_cast<DWORD>(-1);
    fill_common(e);
    Emit(e);
    return r;
}

HANDLE WINAPI MyCreateMutexW(LPSECURITY_ATTRIBUTES a, BOOL own, LPCWSTR name) {
    HANDLE r = g_orig_CreateMutexW(a, own, name);
    Event e;
    e.category = Category::Sync;
    e.api = "CreateMutexW";
    e.action = "create";
    e.target = name ? wstring_to_utf8(name) : "";
    e.ok = r != nullptr;
    fill_common(e);
    Emit(e);
    return r;
}

SC_HANDLE WINAPI MyCreateServiceW(SC_HANDLE scm, LPCWSTR name, LPCWSTR disp,
                                 DWORD acc, DWORD svc, DWORD start, DWORD err,
                                 LPCWSTR bin, LPCWSTR grp, LPDWORD tag,
                                 LPCWSTR dep, LPCWSTR svcacct, LPCWSTR pass) {
    SC_HANDLE r = g_orig_CreateServiceW(scm, name, disp, acc, svc, start, err,
                                       bin, grp, tag, dep, svcacct, pass);
    Event e;
    e.category = Category::Service;
    e.api = "CreateServiceW";
    e.action = "create";
    e.target = name ? wstring_to_utf8(name) : "";
    e.detail = bin ? wstring_to_utf8(bin) : "";
    e.ok = r != nullptr;
    fill_common(e);
    Emit(e);
    return r;
}

// --- installation ----------------------------------------------------------
static void hook(const char* dll, const char* fn, void* detour, void** orig) {
    HookIATAll(dll, fn, detour, orig);
    // Snapshot the real API prologue so the integrity guard can detect a
    // sample patching the target back (unhook) later in the run. The first
    // registration starts the guard thread automatically.
    if (orig != nullptr && *orig != nullptr) {
        eagle::EagleGuardRegisterPrologue(*orig, fn);
    }
}

bool InstallMonitoring() {
    g_pid = GetCurrentProcessId();
    g_ppid = get_parent_pid();
    wchar_t buf[MAX_PATH] = {0};
    if (GetModuleFileNameW(nullptr, buf, MAX_PATH)) g_pname = base_name(buf);

    hook("kernel32.dll", "CreateProcessW", (void*)MyCreateProcessW,
         (void**)&g_orig_CreateProcessW);
    hook("kernel32.dll", "WinExec", (void*)MyWinExec, (void**)&g_orig_WinExec);
    hook("shell32.dll", "ShellExecuteW", (void*)MyShellExecuteW,
         (void**)&g_orig_ShellExecuteW);
    hook("kernel32.dll", "LoadLibraryW", (void*)MyLoadLibraryW,
         (void**)&g_orig_LoadLibraryW);
    hook("kernel32.dll", "CreateFileW", (void*)MyCreateFileW,
         (void**)&g_orig_CreateFileW);
    hook("kernel32.dll", "WriteFile", (void*)MyWriteFile,
         (void**)&g_orig_WriteFile);
    hook("kernel32.dll", "ReadFile", (void*)MyReadFile, (void**)&g_orig_ReadFile);
    hook("kernel32.dll", "DeleteFileW", (void*)MyDeleteFileW,
         (void**)&g_orig_DeleteFileW);
    hook("kernel32.dll", "MoveFileW", (void*)MyMoveFileW,
         (void**)&g_orig_MoveFileW);
    hook("advapi32.dll", "RegSetValueExW", (void*)MyRegSetValueExW,
         (void**)&g_orig_RegSetValueExW);
    hook("advapi32.dll", "RegCreateKeyExW", (void*)MyRegCreateKeyExW,
         (void**)&g_orig_RegCreateKeyExW);
    hook("urlmon.dll", "URLDownloadToFileW", (void*)MyURLDownloadToFileW,
         (void**)&g_orig_URLDownloadToFileW);
    hook("wininet.dll", "InternetOpenUrlW", (void*)MyInternetOpenUrlW,
         (void**)&g_orig_InternetOpenUrlW);
    hook("ws2_32.dll", "connect", (void*)Myconnect, (void**)&g_orig_connect);
    hook("winhttp.dll", "WinHttpConnect", (void*)MyWinHttpConnect,
         (void**)&g_orig_WinHttpConnect);
    hook("winhttp.dll", "WinHttpOpenRequest", (void*)MyWinHttpOpenRequest,
         (void**)&g_orig_WinHttpOpenRequest);
    hook("winhttp.dll", "WinHttpSendRequest", (void*)MyWinHttpSendRequest,
         (void**)&g_orig_WinHttpSendRequest);
    hook("kernel32.dll", "VirtualAllocEx", (void*)MyVirtualAllocEx,
         (void**)&g_orig_VirtualAllocEx);
    hook("kernel32.dll", "WriteProcessMemory", (void*)MyWriteProcessMemory,
         (void**)&g_orig_WriteProcessMemory);
    hook("kernel32.dll", "OpenProcess", (void*)MyOpenProcess,
         (void**)&g_orig_OpenProcess);
    hook("kernel32.dll", "CreateRemoteThread", (void*)MyCreateRemoteThread,
         (void**)&g_orig_CreateRemoteThread);
    hook("kernel32.dll", "CreateRemoteThreadEx", (void*)MyCreateRemoteThreadEx,
         (void**)&g_orig_CreateRemoteThreadEx);
    hook("kernel32.dll", "CreateThread", (void*)MyCreateThread,
         (void**)&g_orig_CreateThread);
    hook("kernel32.dll", "ResumeThread", (void*)MyResumeThread,
         (void**)&g_orig_ResumeThread);
    hook("kernel32.dll", "CreateMutexW", (void*)MyCreateMutexW,
         (void**)&g_orig_CreateMutexW);
    hook("advapi32.dll", "CreateServiceW", (void*)MyCreateServiceW,
         (void**)&g_orig_CreateServiceW);
    return true;
}

}  // namespace eagle
