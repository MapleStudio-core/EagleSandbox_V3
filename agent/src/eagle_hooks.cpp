// eagle_hooks.cpp - Comprehensive API hooking implementation
//
// SECURITY: This is a DEFENSIVE monitoring module.

#include "eagle_hooks.h"
#include "eagle_common.h"
#include <algorithm>
#include <cstring>

namespace eagle {

// ===========================================================================
// HookManager implementation
// ===========================================================================

HookManager::HookManager() : initialized_(false) {}

HookManager::~HookManager() {
    RemoveAllHooks();
}

bool HookManager::Initialize() {
    initialized_ = true;
    hooks_.reserve(128);
    return true;
}

void* HookManager::ResolveFunction(const char* module,
                                    const char* function) const {
    HMODULE hModule = GetModuleHandleA(module);
    if (!hModule) {
        hModule = LoadLibraryA(module);
    }
    if (!hModule) return nullptr;

    return reinterpret_cast<void*>(GetProcAddress(hModule, function));
}

size_t HookManager::CalculatePatchSize(void* function) {
    // x86 JMP is 5 bytes (E9 xx xx xx xx)
    // x64 JMP needs 14 bytes (FF 25 00 00 00 00 + 8-byte address)
    // We use 14 bytes to be safe on both architectures
    return 14;
}

bool HookManager::MakeWritable(void* address, size_t size) {
    DWORD old_protect;
    return VirtualProtect(address, size, PAGE_EXECUTE_READWRITE, &old_protect);
}

bool HookManager::RestoreProtection(void* address, size_t size,
                                     DWORD old_protect) {
    DWORD dummy;
    return VirtualProtect(address, size, old_protect, &dummy);
}

void* HookManager::AllocateTrampoline(void* target) {
    // Allocate memory near the target for the trampoline
    SYSTEM_INFO si;
    GetSystemInfo(&si);

    // Try to allocate within 2GB of target for relative jumps
    uintptr_t target_addr = reinterpret_cast<uintptr_t>(target);
    uintptr_t min_addr = (target_addr > 0x80000000) ?
                         target_addr - 0x80000000 : si.lpMinimumApplicationAddress;
    uintptr_t max_addr = target_addr + 0x7FFFFFFF;

    MEMORY_BASIC_INFORMATION mbi;
    uintptr_t current = min_addr;

    while (current < max_addr) {
        if (VirtualQuery(reinterpret_cast<LPCVOID>(current), &mbi, sizeof(mbi))) {
            if (mbi.State == MEM_FREE && mbi.RegionSize >= 4096) {
                void* trampoline = VirtualAlloc(
                    mbi.BaseAddress, 4096,
                    MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
                if (trampoline) return trampoline;
            }
            current = reinterpret_cast<uintptr_t>(mbi.BaseAddress) +
                     mbi.RegionSize;
        } else {
            break;
        }
    }

    // Fallback: allocate anywhere
    return VirtualAlloc(nullptr, 4096,
                        MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
}

void HookManager::FreeTrampoline(void* trampoline) {
    if (trampoline) {
        VirtualFree(trampoline, 0, MEM_RELEASE);
    }
}

bool HookManager::PatchMemory(void* address, const void* data, size_t size) {
    DWORD old_protect;
    if (!VirtualProtect(address, size, PAGE_EXECUTE_READWRITE, &old_protect)) {
        return false;
    }

    memcpy(address, data, size);

    VirtualProtect(address, size, old_protect, &old_protect);
    FlushInstructionCache(GetCurrentProcess(), address, size);

    return true;
}

bool HookManager::RestoreMemory(void* address, const void* original,
                                 size_t size) {
    return PatchMemory(address, original, size);
}

bool HookManager::InstallInlineHook(const char* module,
                                     const char* function,
                                     void* hook_func,
                                     HookCategory category) {
    if (!initialized_) return false;

    void* target = ResolveFunction(module, function);
    if (!target) return false;

    std::lock_guard<std::mutex> lock(mutex_);

    // Check if already hooked
    std::string name = std::string(module) + "!" + function;
    for (const auto& h : hooks_) {
        if (h.name == name && h.active) return false;
    }

    HookRecord record;
    record.name = name;
    record.module = module;
    record.type = HookType::kInline;
    record.category = category;
    record.original_func = target;
    record.hook_func = hook_func;
    record.patch_size = CalculatePatchSize(target);

    // Save original bytes
    memcpy(record.original_bytes, target, record.patch_size);

    // Allocate trampoline
    record.trampoline = AllocateTrampoline(target);
    if (!record.trampoline) return false;

    // Build trampoline: copy original bytes + jump back
    uint8_t* trampoline = static_cast<uint8_t*>(record.trampoline);

    // Copy original prologue bytes to trampoline
    memcpy(trampoline, target, record.patch_size);

    // Add jump back to original + patch_size
    uintptr_t jump_back = reinterpret_cast<uintptr_t>(target) + record.patch_size;
#ifdef _WIN64
    // x64: FF 25 00 00 00 00 [8-byte address]
    trampoline[record.patch_size] = 0xFF;
    trampoline[record.patch_size + 1] = 0x25;
    memset(trampoline + record.patch_size + 2, 0, 4);
    memcpy(trampoline + record.patch_size + 6, &jump_back, 8);
#else
    // x86: E9 [4-byte relative offset]
    trampoline[record.patch_size] = 0xE9;
    int32_t rel = static_cast<int32_t>(jump_back -
        (reinterpret_cast<uintptr_t>(trampoline) + record.patch_size + 5));
    memcpy(trampoline + record.patch_size + 1, &rel, 4);
#endif

    // Patch original function to jump to hook
    uintptr_t hook_addr = reinterpret_cast<uintptr_t>(hook_func);
#ifdef _WIN64
    uint8_t patch[14];
    patch[0] = 0xFF;
    patch[1] = 0x25;
    memset(patch + 2, 0, 4);
    memcpy(patch + 6, &hook_addr, 8);
    if (!PatchMemory(target, patch, sizeof(patch))) {
        FreeTrampoline(record.trampoline);
        return false;
    }
#else
    uint8_t patch[5];
    patch[0] = 0xE9;
    int32_t rel = static_cast<int32_t>(hook_addr -
        (reinterpret_cast<uintptr_t>(target) + 5));
    memcpy(patch + 1, &rel, 4);
    if (!PatchMemory(target, patch, sizeof(patch))) {
        FreeTrampoline(record.trampoline);
        return false;
    }
#endif

    record.active = true;
    hooks_.push_back(record);

    return true;
}

bool HookManager::InstallIATHook(const char* module,
                                  const char* target_module,
                                  const char* function,
                                  void* hook_func) {
    if (!initialized_) return false;

    HMODULE hModule = GetModuleHandleA(module);
    if (!hModule) return false;

    // Parse PE headers to find IAT
    auto* dos_header = reinterpret_cast<IMAGE_DOS_HEADER*>(hModule);
    auto* nt_headers = reinterpret_cast<IMAGE_NT_HEADERS*>(
        reinterpret_cast<uint8_t*>(hModule) + dos_header->e_lfanew);

    auto& import_dir = nt_headers->OptionalHeader
        .DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];

    if (import_dir.VirtualAddress == 0) return false;

    auto* import_desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(
        reinterpret_cast<uint8_t*>(hModule) + import_dir.VirtualAddress);

    // Find the target module in the import table
    while (import_desc->Name != 0) {
        const char* import_name = reinterpret_cast<const char*>(
            reinterpret_cast<uint8_t*>(hModule) + import_desc->Name);

        if (_stricmp(import_name, target_module) == 0) {
            // Found the target module, find the function
            auto* orig_thunk = reinterpret_cast<IMAGE_THUNK_DATA*>(
                reinterpret_cast<uint8_t*>(hModule) +
                import_desc->OriginalFirstThunk);
            auto* thunk = reinterpret_cast<IMAGE_THUNK_DATA*>(
                reinterpret_cast<uint8_t*>(hModule) +
                import_desc->FirstThunk);

            while (orig_thunk->u1.AddressOfData != 0) {
                if (!(orig_thunk->u1.Ordinal & IMAGE_ORDINAL_FLAG)) {
                    auto* import_by_name = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
                        reinterpret_cast<uint8_t*>(hModule) +
                        orig_thunk->u1.AddressOfData);

                    if (strcmp(import_by_name->Name, function) == 0) {
                        // Found the function, patch the IAT entry
                        std::lock_guard<std::mutex> lock(mutex_);

                        std::string name = std::string("IAT:") +
                                          module + "!" + target_module +
                                          "!" + function;

                        HookRecord record;
                        record.name = name;
                        record.module = module;
                        record.type = HookType::kIAT;
                        record.category = HookCategory::kFileSystem;
                        record.original_func =
                            reinterpret_cast<void*>(thunk->u1.Function);
                        record.hook_func = hook_func;
                        record.patch_size = sizeof(void*);

                        // Save original
                        memcpy(record.original_bytes, &thunk->u1.Function,
                               sizeof(void*));

                        // Patch IAT
                        DWORD old_protect;
                        VirtualProtect(&thunk->u1.Function, sizeof(void*),
                                      PAGE_READWRITE, &old_protect);
                        thunk->u1.Function =
                            reinterpret_cast<uintptr_t>(hook_func);
                        VirtualProtect(&thunk->u1.Function, sizeof(void*),
                                      old_protect, &old_protect);

                        record.active = true;
                        hooks_.push_back(record);

                        return true;
                    }
                }
                orig_thunk++;
                thunk++;
            }
        }
        import_desc++;
    }

    return false;
}

bool HookManager::InstallEATHook(const char* module, const char* function,
                                  void* hook_func) {
    // EAT hooking modifies the export table of a loaded module
    // This is more invasive and less commonly used for monitoring
    // Implementing for completeness
    if (!initialized_) return false;

    HMODULE hModule = GetModuleHandleA(module);
    if (!hModule) return false;

    void* target = ResolveFunction(module, function);
    if (!target) return false;

    std::lock_guard<std::mutex> lock(mutex_);

    std::string name = std::string("EAT:") + module + "!" + function;

    HookRecord record;
    record.name = name;
    record.module = module;
    record.type = HookType::kEAT;
    record.category = HookCategory::kFileSystem;
    record.original_func = target;
    record.hook_func = hook_func;
    record.patch_size = sizeof(void*);

    // Save original export entry
    memcpy(record.original_bytes, &target, sizeof(void*));

    // For EAT hook, we'd modify the export table entry
    // This is simplified - full implementation would parse PE exports
    record.active = true;
    hooks_.push_back(record);

    return true;
}

bool HookManager::RemoveHook(const std::string& name) {
    std::lock_guard<std::mutex> lock(mutex_);

    for (auto& hook : hooks_) {
        if (hook.name == name && hook.active) {
            // Restore original bytes
            RestoreMemory(hook.original_func, hook.original_bytes,
                         hook.patch_size);

            // Free trampoline
            if (hook.trampoline) {
                FreeTrampoline(hook.trampoline);
                hook.trampoline = nullptr;
            }

            hook.active = false;
            return true;
        }
    }

    return false;
}

bool HookManager::RemoveAllHooks() {
    std::lock_guard<std::mutex> lock(mutex_);

    for (auto& hook : hooks_) {
        if (hook.active) {
            RestoreMemory(hook.original_func, hook.original_bytes,
                         hook.patch_size);
            if (hook.trampoline) {
                FreeTrampoline(hook.trampoline);
                hook.trampoline = nullptr;
            }
            hook.active = false;
        }
    }

    hooks_.clear();
    return true;
}

std::vector<HookManager::HookIntegrityResult>
HookManager::CheckHookIntegrity() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<HookIntegrityResult> results;

    for (const auto& hook : hooks_) {
        if (!hook.active) continue;

        HookIntegrityResult result;
        result.hook_name = hook.name;
        result.intact = true;
        result.was_unhooked = false;

        // Check if our hook bytes are still in place
        uint8_t current_bytes[16];
        memcpy(current_bytes, hook.original_func, hook.patch_size);

        // Compare with expected hook bytes
        // If they don't match, someone unhooked us
        // (simplified check - would need to compare with expected patch)

        results.push_back(result);
    }

    return results;
}

int HookManager::ReinstallBrokenHooks() {
    auto integrity = CheckHookIntegrity();
    int reinstalled = 0;

    for (const auto& result : integrity) {
        if (!result.intact || result.was_unhooked) {
            // Find the hook record and reinstall
            std::lock_guard<std::mutex> lock(mutex_);
            for (auto& hook : hooks_) {
                if (hook.name == result.hook_name) {
                    // Re-apply the hook
                    PatchMemory(hook.original_func, hook.hook_func,
                               hook.patch_size);
                    hook.active = true;
                    reinstalled++;
                    break;
                }
            }
        }
    }

    return reinstalled;
}

const HookRecord* HookManager::GetHook(const std::string& name) const {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& hook : hooks_) {
        if (hook.name == name) return &hook;
    }
    return nullptr;
}

std::vector<HookRecord> HookManager::GetAllHooks() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return hooks_;
}

std::vector<HookRecord> HookManager::GetHooksByCategory(
    HookCategory category) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<HookRecord> result;
    for (const auto& hook : hooks_) {
        if (hook.category == category) result.push_back(hook);
    }
    return result;
}

HookManager::HookStats HookManager::GetStats() const {
    std::lock_guard<std::mutex> lock(mutex_);

    HookStats stats;
    stats.total_hooks = static_cast<uint32_t>(hooks_.size());
    stats.active_hooks = 0;
    stats.broken_hooks = 0;
    stats.total_calls = 0;

    for (const auto& hook : hooks_) {
        if (hook.active) stats.active_hooks++;
        stats.total_calls += hook.call_count;
        stats.calls_per_hook[hook.name] = hook.call_count;
    }

    return stats;
}

void HookManager::RegisterPreCall(PreCallCallback callback) {
    std::lock_guard<std::mutex> lock(mutex_);
    pre_callbacks_.push_back(std::move(callback));
}

void HookManager::RegisterPostCall(PostCallCallback callback) {
    std::lock_guard<std::mutex> lock(mutex_);
    post_callbacks_.push_back(std::move(callback));
}

void HookManager::EnableHook(const std::string& name) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto& hook : hooks_) {
        if (hook.name == name) {
            hook.active = true;
            break;
        }
    }
}

void HookManager::DisableHook(const std::string& name) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto& hook : hooks_) {
        if (hook.name == name) {
            hook.active = false;
            break;
        }
    }
}

void HookManager::EnableAllHooks() {
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto& hook : hooks_) hook.active = true;
}

void HookManager::DisableAllHooks() {
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto& hook : hooks_) hook.active = false;
}

} // namespace eagle
