cmake_minimum_required(VERSION 3.25)

project(psd VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

include(FetchContent)
include(CTest)

if(POLICY CMP0169)
    cmake_policy(SET CMP0169 OLD)
endif()

set(JSON_BuildTests OFF CACHE BOOL "" FORCE)
set(JSON_Install OFF CACHE BOOL "" FORCE)
set(CLI11_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(CLI11_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(FMT_TEST OFF CACHE BOOL "" FORCE)
set(FMT_DOC OFF CACHE BOOL "" FORCE)
set(FMT_INSTALL OFF CACHE BOOL "" FORCE)
set(DOCTEST_WITH_TESTS OFF CACHE BOOL "" FORCE)

FetchContent_Declare(
    nlohmann_json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG v3.12.0
    GIT_SHALLOW TRUE
    SYSTEM)
FetchContent_Declare(
    cli11
    GIT_REPOSITORY https://github.com/CLIUtils/CLI11.git
    GIT_TAG v2.7.2
    GIT_SHALLOW TRUE
    SYSTEM)
FetchContent_Declare(
    fmt
    GIT_REPOSITORY https://github.com/fmtlib/fmt.git
    GIT_TAG 12.2.1
    GIT_SHALLOW TRUE
    SYSTEM)
FetchContent_Declare(
    doctest
    GIT_REPOSITORY https://github.com/doctest/doctest.git
    GIT_TAG v2.5.3
    GIT_SHALLOW TRUE
    SYSTEM)
FetchContent_Declare(
    picosha2
    GIT_REPOSITORY https://github.com/okdshin/PicoSHA2.git
    GIT_TAG 161cb3fc4170fa7a3eca9e582cebd27cc4d1fe29)

FetchContent_MakeAvailable(nlohmann_json cli11 fmt)
if(BUILD_TESTING)
    FetchContent_MakeAvailable(doctest)
endif()

FetchContent_GetProperties(picosha2)
if(NOT picosha2_POPULATED)
    FetchContent_Populate(picosha2)
endif()

add_library(picosha2 INTERFACE)
add_library(picosha2::picosha2 ALIAS picosha2)
target_include_directories(picosha2 SYSTEM INTERFACE "${picosha2_SOURCE_DIR}")

add_library(psd_warnings INTERFACE)
if(MSVC)
    target_compile_options(psd_warnings INTERFACE /W4 /WX /permissive-)
else()
    target_compile_options(psd_warnings INTERFACE
        -Wall
        -Wextra
        -Wpedantic
        -Wconversion
        -Wsign-conversion
        -Wshadow
        -Wnon-virtual-dtor
        -Wold-style-cast
        -Woverloaded-virtual
        -Werror)
endif()

add_library(psd_core STATIC
    src/core/sha256.cpp
    src/core/util.cpp
    src/disc/cdrom_sector.cpp
    src/disc/cue_sheet.cpp
    src/disc/disc_image.cpp
    src/disc/iso9660.cpp
    src/disc/psx_exe.cpp
    src/disc/mips.cpp
    src/disc/psx_disasm.cpp
    src/disc/psx_check.cpp
    src/disc/delink.cpp
    src/disc/psyq_obj.cpp
    src/disc/exe_diff.cpp
    src/disc/exe_link.cpp
    src/disc/exe_build.cpp
    src/disc/exe_settle.cpp
    src/disc/exe_tools.cpp
    src/disc/manifest.cpp
    src/disc/extractor.cpp
    src/disc/verifier.cpp
    src/disc/builder.cpp)
target_include_directories(psd_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(psd_core
    PUBLIC fmt::fmt
    PRIVATE nlohmann_json::nlohmann_json picosha2::picosha2 psd_warnings)

add_executable(psd src/cli/main.cpp)
target_link_libraries(psd PRIVATE psd_core CLI11::CLI11 fmt::fmt psd_warnings)

if(BUILD_TESTING)
add_executable(psd_tests
    tests/test_main.cpp
    tests/test_libraries.cpp
    tests/test_result.cpp
    tests/test_binary_io.cpp
    tests/test_sha256.cpp
    tests/test_util.cpp
    tests/test_cdrom_sector.cpp
    tests/test_cue_sheet.cpp
    tests/test_synthetic_disc.cpp
    tests/test_disc_image.cpp
    tests/test_iso9660.cpp
    tests/test_psx_exe.cpp
    tests/test_mips.cpp
    tests/test_psx_disasm.cpp
    tests/test_delink.cpp
    tests/test_diff.cpp
    tests/test_link_pack.cpp
    tests/test_build_config.cpp
    tests/test_exe_tools.cpp
    tests/test_settle.cpp
    tests/test_protected_ranges.cpp
    tests/test_manifest.cpp
    tests/test_extractor.cpp
    tests/test_verifier.cpp
    tests/test_roundtrip.cpp
    tests/test_review.cpp
    tests/test_cli.cpp
    tests/synthetic_disc.cpp)
target_include_directories(psd_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/tests")
target_link_libraries(psd_tests PRIVATE psd_core doctest::doctest nlohmann_json::nlohmann_json psd_warnings)

add_dependencies(psd_tests psd)
include("${doctest_SOURCE_DIR}/scripts/cmake/doctest.cmake")
doctest_discover_tests(psd_tests)
endif()
