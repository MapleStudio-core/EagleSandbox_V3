// eagle_hook.h - original API interception engine for the EagleSandbox agent.
//
// Two complementary, independently-authored techniques are provided:
//   * HookIAT / HookIATAll : patch the import address table of loaded modules.
//     This is the primary, dependency-free interception path and is robust
//     because it requires no instruction decoding.
//   * HookInline           : build a trampoline by copying the original
//     prologue. It uses an original x86-64 instruction-length decoder so that
//     RIP-relative instructions are copied verbatim. If the decoder cannot
//     confidently size the prologue it refuses to hook (fail-closed).
#pragma once

#include <windows.h>
#include <cstddef>

namespace eagle {

// Install an inline (trampoline) hook. On success returns true and sets
// *original to a callable trampoline executing the original code. Not thread
// safe with respect to the target function being called concurrently; callers
// must ensure quiescence or rely on IAT hooks for live interception.
bool HookInline(void* target, void* detour, void** original);

// Patch the import `funcName` (imported from `dllName`) inside `module`.
// Stores the previous target in *original (only the first successful patch
// writes *original when called through HookIATAll).
bool HookIAT(HMODULE module, LPCSTR dllName, LPCSTR funcName,
             void* detour, void** original);

// Patch `funcName` across every module currently loaded in the process.
void HookIATAll(LPCSTR dllName, LPCSTR funcName, void* detour, void** original);

// Change memory protection to RWX and return the previous protection.
bool Unprotect(void* addr, size_t len, DWORD* oldProtect);

}  // namespace eagle
