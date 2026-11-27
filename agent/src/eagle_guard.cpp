// eagle_guard.cpp - original agent integrity watchdog for EagleSandbox.
//
// See eagle_guard.h for the compliance statement and the overall design.
// This translation unit implements:
//   * a dependency-free CRC32 (reflected IEEE) used to fingerprint hooked
//     function prologues,
//   * a periodic self-check thread validating those prologues and the agent's
//     own .text section protection,
//   * an event-sequence continuity watchdog over the serialized stream.
#define _WIN32_WINNT 0x0601
#include "eagle_guard.h"
#include "eagle_common.h"
#include "eagle_monitor.h"

#include <windows.h>

#include <cctype>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

namespace eagle {

std::atomic<bool> g_eagleIntegrityBreached{false};

namespace {

// --- CRC32 (reflected IEEE 802.3, table built once at startup) -------------
uint32_t g_crcTable[256];
struct CrcTableInit {
    CrcTableInit() {
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) {
                c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            }
            g_crcTable[i] = c;
        }
    }
};
const CrcTableInit g_crcInit;

uint32_t crc32(const void* data, size_t len) {
    const unsigned char* p = static_cast<const unsigned char*>(data);
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        c = g_crcTable[(c ^ p[i]) & 0xFFu] ^ (c >> 8);
    }
    return c ^ 0xFFFFFFFFu;
}

// Number of leading bytes captured per hooked function. Enough to contain any
// inline-hook jmp/call patch while staying cheap to re-hash.
constexpr size_t kPrologueBytes = 16;

struct PrologueEntry {
    const unsigned char* addr = nullptr;
    std::string name;
    uint32_t crc = 0;
};

std::mutex g_guard_mu;
std::vector<PrologueEntry> g_prologues;
std::atomic<bool> g_guard_running{false};
// Next sequence number the watchdog expects in the event stream.
std::atomic<int64_t> g_expected_seq{1};

int64_t now_micros() {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t v = (uint64_t(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    // 100-ns intervals since 1601-01-01 -> microseconds since 1970-01-01
    return static_cast<int64_t>((v - 116444736000000000ULL) / 10ULL);
}

// Record a breach exactly once: set the flag and emit an agent meta-event so
// the tampering attempt is written into the report. seq stays 0: integrity
// markers are metadata, not part of the sample's monotonic stream (the
// watchdog and the control plane both skip seq <= 0).
void recordBreach(const std::string& what, const std::string& detail) {
    if (g_eagleIntegrityBreached.exchange(true)) return;
    Event e;
    e.seq = 0;
    e.ts = now_micros();
    e.category = Category::Memory;
    e.api = "eagle_guard";
    e.pid = GetCurrentProcessId();
    e.action = "integrity-breach";
    e.target = what;
    e.detail = detail;
    e.ok = false;
    Emit(e);
}

// Re-validate every registered hooked-function prologue.
void checkPrologues() {
    std::lock_guard<std::mutex> lk(g_guard_mu);
    for (const PrologueEntry& p : g_prologues) {
        uint32_t now = crc32(p.addr, kPrologueBytes);
        if (now != p.crc) {
            recordBreach("hooked-prologue-modified",
                         p.name + " prologue CRC32 changed "
                         "(hooks removed or re-patched)");
        }
    }
}

// The agent's own code section must never be writable after injection: a
// sample making it RW is an unhook precursor.
void checkSelfWritable() {
    HMODULE self = nullptr;
    if (!GetModuleHandleExA(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCSTR>(&checkSelfWritable), &self) ||
        !self) {
        return;
    }
    auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(self);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    auto* nt = reinterpret_cast<PIMAGE_NT_HEADERS>(
        reinterpret_cast<unsigned char*>(self) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;
    IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if (strncmp(reinterpret_cast<const char*>(sec->Name), ".text", 5) != 0) {
            continue;
        }
        void* addr = reinterpret_cast<unsigned char*>(self) + sec->VirtualAddress;
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(addr, &mbi, sizeof(mbi)) == 0) return;
        const DWORD writable = PAGE_READWRITE | PAGE_WRITECOPY |
                               PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
        if (mbi.Protect & writable) {
            recordBreach("agent-module-writable",
                         ".text of the agent image was made writable "
                         "(unhook precursor)");
        }
        return;
    }
}

void guard_loop() {
    while (g_guard_running.load()) {
        for (int i = 0; i < 20 && g_guard_running.load(); ++i) {
            Sleep(100);  // 2 s tick, responsive to stop
        }
        if (!g_guard_running.load()) break;
        checkPrologues();
        checkSelfWritable();
        if (HasBuffered()) {
            EagleGuardCheckReportSeqs(SerializeEvents());
        }
    }
}

}  // namespace

bool EagleIntegrityBreached() { return g_eagleIntegrityBreached.load(); }

void EagleGuardRegisterPrologue(const void* target, const char* name) {
    if (!target) return;
    {
        std::lock_guard<std::mutex> lk(g_guard_mu);
        PrologueEntry p;
        p.addr = static_cast<const unsigned char*>(target);
        p.name = name ? name : "?";
        p.crc = crc32(p.addr, kPrologueBytes);
        g_prologues.push_back(p);
    }
    EagleGuardStart();  // idempotent; starts the thread on first registration
}

void EagleGuardStart() {
    bool expected = false;
    if (!g_guard_running.compare_exchange_strong(expected, true)) return;
    std::thread(guard_loop).detach();
}

void EagleGuardStop() { g_guard_running.store(false); }

void EagleGuardCheckReportSeqs(const std::string& json) {
    // Parse the flat "seq":<int> fields emitted by SerializeEvents().
    static const char kKey[] = "\"seq\":";
    size_t pos = 0;
    while ((pos = json.find(kKey, pos)) != std::string::npos) {
        pos += sizeof(kKey) - 1;
        size_t end = pos;
        if (end < json.size() && json[end] == '-') ++end;
        while (end < json.size() &&
               std::isdigit(static_cast<unsigned char>(json[end]))) {
            ++end;
        }
        if (end == pos) continue;
        int64_t seq = std::strtoll(json.substr(pos, end - pos).c_str(),
                                   nullptr, 10);
        pos = end;
        if (seq <= 0) continue;  // agent meta-event, not part of the stream
        int64_t expected = g_expected_seq.load();
        if (seq > expected) {
            g_expected_seq.store(seq + 1);
            recordBreach("event-seq-gap",
                         "expected seq " + std::to_string(expected) +
                             ", saw " + std::to_string(seq) +
                             ": events were silenced or the buffer was patched");
        } else if (seq == expected) {
            g_expected_seq.store(seq + 1);
        }
        // seq < expected: a re-scan of an already-validated chunk; ignore.
    }
}

}  // namespace eagle
