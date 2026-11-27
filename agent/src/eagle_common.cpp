// eagle_common.cpp - definitions for the shared agent types.
#define _WIN32_WINNT 0x0601
#include "eagle_common.h"

#include <windows.h>

namespace eagle {

const char* category_to_str(Category c) {
    switch (c) {
        case Category::Process: return "process";
        case Category::File: return "file";
        case Category::Registry: return "registry";
        case Category::Network: return "network";
        case Category::Thread: return "thread";
        case Category::Memory: return "memory";
        case Category::Service: return "service";
        case Category::Wmi: return "wmi";
        case Category::Module: return "module";
        case Category::Sync: return "sync";
        case Category::Misc: return "misc";
    }
    return "misc";
}

static std::string wstring_to_utf8_impl(const wchar_t* s, size_t len) {
    if (!s || len == 0) return std::string();
    int need = WideCharToMultiByte(CP_UTF8, 0, s, static_cast<int>(len),
                                   nullptr, 0, nullptr, nullptr);
    if (need <= 0) return std::string();
    std::string out(static_cast<size_t>(need), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s, static_cast<int>(len), &out[0], need,
                       nullptr, nullptr);
    return out;
}

std::string wstring_to_utf8(const wchar_t* s, size_t len) {
    return wstring_to_utf8_impl(s, len);
}

std::string wstring_to_utf8(const std::wstring& s) {
    return wstring_to_utf8_impl(s.c_str(), s.size());
}

}  // namespace eagle
