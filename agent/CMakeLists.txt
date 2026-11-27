# CMake build for the EagleSandbox guest monitoring agent (Windows DLL).
#
# This is original build infrastructure for the EagleSandbox project. To build
# natively on Windows with Visual Studio:
#   cmake -B build && cmake --build build
# To cross-compile from Linux (MinGW-w64):
#   cmake -B build-mingw -DCMAKE_SYSTEM_NAME=Windows \
#     -DCMAKE_C_COMPILER=x86_64-w64-mingw32-gcc \
#     -DCMAKE_CXX_COMPILER=x86_64-w64-mingw32-g++ . && cmake --build build-mingw
cmake_minimum_required(VERSION 3.16)
project(EagleAgent CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
add_definitions(-D_WIN32_WINNT=0x0601)

set(EAGLE_AGENT_SOURCES
    src/eagle_common.cpp
    src/eagle_attack.cpp
    src/eagle_hook.cpp
    src/eagle_monitor.cpp
    src/eagle_transport.cpp
    src/eagle_spoof.cpp
    src/eagle_contain.cpp
    src/eagle_guard.cpp
    src/main.cpp
)

add_library(eagle_agent SHARED ${EAGLE_AGENT_SOURCES})
target_include_directories(eagle_agent PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)

target_link_libraries(eagle_agent
    winhttp
    wininet
    urlmon
    ws2_32
    advapi32
    kernel32
    user32
    ole32
    shell32
    psapi
    iphlpapi
)
