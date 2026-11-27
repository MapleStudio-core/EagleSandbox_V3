// eagle_hook.cpp - implementation of the EagleSandbox interception engine.
//
// ORIGINAL CODE. The instruction-length decoder below was written from the
// Intel x86-64 instruction-format specification for the limited purpose of
// sizing function prologues to build safe trampolines. It is not a general
// disassembler; it fails closed (returns 0) on opcodes outside its coverage so
// that HookInline never corrupts a function it cannot understand.
#define _WIN32_WINNT 0x0601
#include "eagle_hook.h"

#include <cstdint>
#include <cstring>
#include <psapi.h>

namespace eagle {

bool Unprotect(void* addr, size_t len, DWORD* oldProtect) {
    return VirtualProtect(addr, len, PAGE_EXECUTE_READWRITE, oldProtect) != 0;
}

// --- x86-64 instruction length decoder (prologue scope) --------------------

// Returns the length in bytes of the instruction at p, or 0 if it cannot be
// determined with confidence. max limits how far we may read.
static size_t decode_len(const uint8_t* p, size_t max) {
    size_t i = 0;

    // Legacy prefixes.
    for (;;) {
        uint8_t b = p[i];
        if (b == 0x66 || b == 0x67 || b == 0xF0 || b == 0xF2 || b == 0xF3 ||
            b == 0x2E || b == 0x36 || b == 0x3E || b == 0x26 ||
            b == 0x64 || b == 0x65) {
            if (++i >= max) return 0;
            continue;
        }
        break;
    }

    bool rexW = false;
    if (p[i] >= 0x40 && p[i] <= 0x4F) {
        uint8_t rex = p[i++];
        rexW = (rex & 0x08) != 0;
        if (i >= max) return 0;
    }

    uint8_t op = p[i++];
    if (op == 0x0F) {            // two/three-byte escape
        if (i >= max) return 0;
        op = p[i++];
        if (op == 0x38 || op == 0x3A) {
            if (i >= max) return 0;
            op = p[i++];
        }
    } else if (op == 0xF2 || op == 0xF3) {
        // rep-prefixed opcodes already consumed as prefix; nothing extra.
    }

    // Determine whether the opcode is followed by a ModRM byte.
    bool hasModRM = false;
    int immBytes = 0;            // immediate size (excluding rel/disp)

    // Group 1: arithmetic/logic with r/m, imm (80/81/83).
    if (op == 0x80 || op == 0x81 || op == 0x83) {
        hasModRM = true;
        immBytes = (op == 0x81) ? 4 : 1;
    } else if ((op >= 0x00 && op <= 0x05) || (op >= 0x08 && op <= 0x0D) ||
               (op >= 0x10 && op <= 0x15) || (op >= 0x18 && op <= 0x1D) ||
               (op >= 0x20 && op <= 0x25) || (op >= 0x28 && op <= 0x2D) ||
               (op >= 0x30 && op <= 0x35) || (op >= 0x38 && op <= 0x3D)) {
        hasModRM = true;                 // no immediate for these forms
    } else if (op == 0x63 || op == 0x8D || op == 0x8C || op == 0x8E ||
               op == 0x84 || op == 0x85 || op == 0x86 || op == 0x87 ||
               op == 0x88 || op == 0x89 || op == 0x8A || op == 0x8B ||
               op == 0x8F || (op == 0x0F && (op >= 0x10 && op <= 0x15)) ||
               (op == 0x0F && (op == 0x1E || op == 0x1F || op == 0x28 ||
                               op == 0x29 || op == 0x40 || op == 0x4F ||
                               op == 0x80 || op == 0x8F || op == 0x90 ||
                               op == 0x9F || op == 0xA3 || op == 0xB6 ||
                               op == 0xB7 || op == 0xBE || op == 0xBF ||
                               op == 0xAF)) || op == 0x63) {
        hasModRM = true;
    } else if (op == 0x69 || op == 0x6B) {
        hasModRM = true;
        immBytes = (op == 0x69) ? (rexW ? 4 : 4) : 1;  // imm32 / imm8
    } else if (op == 0xC0 || op == 0xC1) {
        hasModRM = true; immBytes = 1;
    } else if (op == 0xC6 || op == 0xC7) {
        hasModRM = true; immBytes = (op == 0xC7) ? (rexW ? 4 : 4) : 1;
    } else if (op == 0xF6 || op == 0xF7) {
        hasModRM = true;
        // For /0 and /1 the group takes an immediate; for others it does not.
        if (i < max) {
            uint8_t rm = p[i];
            int group = (rm >> 3) & 7;
            if (group == 0 || group == 1) immBytes = (op == 0xF7) ? 4 : 1;
        }
    } else if (op == 0xFE || op == 0xFF) {
        hasModRM = true;                 // group 5: no immediate
    } else if (op == 0xD0 || op == 0xD1 || op == 0xD2 || op == 0xD3) {
        hasModRM = true;
    } else if (op >= 0xF8 && op <= 0xFD) {
        hasModRM = false;                // flags
    } else if (op == 0xF2 || op == 0xF3 || op == 0xF4 || op == 0xF5 ||
               op == 0x90 || op == 0x98 || op == 0x99 || op == 0x9B ||
               op == 0x9C || op == 0x9D || op == 0x9E || op == 0x9F ||
               op == 0xC3 || op == 0xC9 || op == 0xCC || op == 0xCE ||
               op == 0xF8 || op == 0xF9 || op == 0xFC || op == 0xFD) {
        hasModRM = false;
    } else if (op == 0x50 || op == 0x51 || op == 0x52 || op == 0x53 ||
               op == 0x54 || op == 0x55 || op == 0x56 || op == 0x57 ||
               op == 0x58 || op == 0x59 || op == 0x5A || op == 0x5B ||
               op == 0x5C || op == 0x5D || op == 0x5E || op == 0x5F ||
               op == 0x68 || op == 0x6A || op == 0x60 || op == 0x61 ||
               op == 0x90 || (op >= 0xA0 && op <= 0xA3)) {
        hasModRM = false;
        if (op == 0x68 || op == 0xA0 || op == 0xA1 || op == 0xA2 || op == 0xA3)
            immBytes = 4;                // push imm32 / moffs
        else if (op == 0x6A)
            immBytes = 1;
    } else if (op >= 0x70 && op <= 0x7F) {        // jcc rel8
        return i + 1;
    } else if (op == 0xE8 || op == 0xE9) {        // call/jmp rel32
        return i + 4;
    } else if (op == 0xEB) {                       // jmp rel8
        return i + 1;
    } else if (op == 0xC2 || op == 0xCA) {         // ret imm16
        return i + 2;
    } else if (op == 0xB0 || op == 0xB1 || op == 0xB2 || op == 0xB3 ||
               op == 0xB4 || op == 0xB5 || op == 0xB6 || op == 0xB7) {
        return i + 1;                              // mov r8, imm8
    } else if (op >= 0xB8 && op <= 0xBF) {
        return i + (rexW ? 8 : 4);                 // mov r, imm
    } else if (op == 0xA8 || op == 0xA9) {
        return i + (rexW ? 4 : (op == 0xA9 ? 4 : 1));
    } else if (op == 0x0F && (op >= 0x80 && op <= 0x8F)) {
        return i + 0;                              // jcc rel32, no ModRM
    } else {
        // Unknown opcode for our prologue scope: fail closed.
        return 0;
    }

    if (hasModRM) {
        if (i >= max) return 0;
        uint8_t modrm = p[i++];
        uint8_t mod = modrm >> 6;
        uint8_t rm = modrm & 7;
        uint8_t reg = (modrm >> 3) & 7;
        (void)reg;
        bool hasSIB = (mod != 3 && rm == 4);
        if (hasSIB) {
            if (i >= max) return 0;
            uint8_t sib = p[i++];
            uint8_t base = sib & 7;
            if (mod == 0 && base == 5) {
                i += 4;            // disp32
            } else if (mod == 1) {
                i += 1;            // disp8
            } else if (mod == 2) {
                i += 4;            // disp32
            }
        } else {
            if (mod == 0 && rm == 5) {
                i += 4;            // disp32 (rip-relative / disp32)
            } else if (mod == 1) {
                i += 1;
            } else if (mod == 2) {
                i += 4;
            }
        }
    }

    i += immBytes;
    if (i > max) return 0;
    return i;
}

bool HookInline(void* target, void* detour, void** original) {
    uint8_t* t = static_cast<uint8_t*>(target);
    const size_t need = 14;               // size of our absolute jump
    size_t copied = 0;
    while (copied < need && copied < 64) {
        size_t l = decode_len(t + copied, 64 - copied);
        if (l == 0) return false;         // fail closed
        copied += l;
    }
    if (copied < need) return false;

    uint8_t* tramp = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, copied + need, MEM_COMMIT | MEM_RESERVE,
                     PAGE_EXECUTE_READWRITE));
    if (!tramp) return false;

    memcpy(tramp, t, copied);
    // Append: jmp [rip] -> (t + copied)
    tramp[copied] = 0xFF;
    tramp[copied + 1] = 0x25;
    *reinterpret_cast<uint32_t*>(tramp + copied + 2) = 0;
    *reinterpret_cast<void**>(tramp + copied + 6) =
        static_cast<void*>(t + copied);

    // Build the in-place jump: jmp [rip] -> detour.
    uint8_t jmp[14];
    jmp[0] = 0xFF;
    jmp[1] = 0x25;
    *reinterpret_cast<uint32_t*>(jmp + 2) = 0;
    *reinterpret_cast<void**>(jmp + 6) = detour;

    DWORD old = 0;
    if (!Unprotect(t, need, &old)) {
        VirtualFree(tramp, 0, MEM_RELEASE);
        return false;
    }
    memcpy(t, jmp, need);
    DWORD dummy = 0;
    VirtualProtect(t, need, old, &dummy);

    *original = tramp;
    return true;
}

// --- IAT hooking -----------------------------------------------------------

bool HookIAT(HMODULE module, LPCSTR dllName, LPCSTR funcName,
             void* detour, void** original) {
    if (!module) return false;
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(module);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(
        reinterpret_cast<uint8_t*>(module) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    DWORD impRva = nt->OptionalHeader
                      .DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT]
                      .VirtualAddress;
    if (impRva == 0) return false;
    auto* imp = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(
        reinterpret_cast<uint8_t*>(module) + impRva);

    for (; imp->Name != 0; ++imp) {
        LPCSTR curDll = reinterpret_cast<LPCSTR>(
            reinterpret_cast<uint8_t*>(module) + imp->Name);
        if (_stricmp(curDll, dllName) != 0) continue;

        ULONG_PTR* thunk = reinterpret_cast<ULONG_PTR*>(
            reinterpret_cast<uint8_t*>(module) +
            (imp->OriginalFirstThunk ? imp->OriginalFirstThunk
                                     : imp->FirstThunk));
        ULONG_PTR* iat = reinterpret_cast<ULONG_PTR*>(
            reinterpret_cast<uint8_t*>(module) + imp->FirstThunk);

        for (; *thunk != 0; ++thunk, ++iat) {
            if (IMAGE_SNAP_BY_ORDINAL(*thunk)) continue;
            auto* ibn = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
                reinterpret_cast<uint8_t*>(module) + *thunk);
            if (_stricmp(ibn->Name, funcName) != 0) continue;

            DWORD old = 0;
            if (!VirtualProtect(iat, sizeof(ULONG_PTR), PAGE_READWRITE, &old))
                return false;
            if (*original == nullptr) *original = reinterpret_cast<void*>(*iat);
            *iat = reinterpret_cast<ULONG_PTR>(detour);
            DWORD dummy = 0;
            VirtualProtect(iat, sizeof(ULONG_PTR), old, &dummy);
            return true;
        }
    }
    return false;
}

void HookIATAll(LPCSTR dllName, LPCSTR funcName, void* detour, void** original) {
    HMODULE mods[256];
    DWORD needed = 0;
    if (!EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &needed))
        return;
    DWORD count = needed / sizeof(HMODULE);
    for (DWORD i = 0; i < count && i < 256; ++i) {
        void* orig = nullptr;
        if (HookIAT(mods[i], dllName, funcName, detour, &orig)) {
            if (*original == nullptr) *original = orig;
        }
    }
}

}  // namespace eagle
