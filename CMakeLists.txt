cmake_minimum_required(VERSION 3.16)
project(janus VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

find_package(PkgConfig REQUIRED)
find_package(Threads REQUIRED)

pkg_check_modules(NCURSES REQUIRED IMPORTED_TARGET ncursesw)
find_package(CURL REQUIRED)
pkg_check_modules(OLM     REQUIRED IMPORTED_TARGET olm)
pkg_check_modules(SQLITE  REQUIRED IMPORTED_TARGET sqlite3)
pkg_check_modules(CRYPTO  REQUIRED IMPORTED_TARGET libcrypto)

# nlohmann/json is header-only: use the system copy, otherwise download it.
find_package(nlohmann_json 3.9 QUIET)
if(NOT nlohmann_json_FOUND)
  message(STATUS "nlohmann_json not found, fetching it")
  include(FetchContent)
  FetchContent_Declare(json
    URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz)
  FetchContent_MakeAvailable(json)
endif()

add_executable(janus
  src/main.cpp
  src/util.cpp
  src/http.cpp
  src/store.cpp
  src/client.cpp
  src/crypto.cpp
  src/secrets.cpp
  src/verification.cpp
  src/commands.cpp
  src/ui.cpp
)

target_compile_definitions(janus PRIVATE JANUS_VERSION="${PROJECT_VERSION}"
                                         NCURSES_WIDECHAR=1 _XOPEN_SOURCE_EXTENDED=1)
target_compile_options(janus PRIVATE -Wall -Wextra -Wno-unused-parameter)
target_link_libraries(janus PRIVATE
  PkgConfig::NCURSES CURL::libcurl PkgConfig::OLM PkgConfig::SQLITE PkgConfig::CRYPTO
  nlohmann_json::nlohmann_json Threads::Threads)

# After linking: strip the binary and delete the intermediate object files
# (like "make clean", but keeping janus). Use -DJANUS_STRIP=OFF for debugging
# or for fast incremental rebuilds.
option(JANUS_STRIP "strip the binary and remove object files after building" ON)
if(JANUS_STRIP)
  if(NOT CMAKE_STRIP)
    message(FATAL_ERROR "strip not found (set -DJANUS_STRIP=OFF to build without it)")
  endif()
  add_custom_command(TARGET janus POST_BUILD
    COMMAND ${CMAKE_STRIP} --strip-all $<TARGET_FILE:janus>
    COMMAND ${CMAKE_COMMAND} -E rm -f $<TARGET_OBJECTS:janus>
    COMMAND_EXPAND_LISTS
    COMMENT "Stripping janus and removing object files")
endif()

install(TARGETS janus RUNTIME DESTINATION bin)
