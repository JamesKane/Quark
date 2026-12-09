# Bare-metal cross toolchain for Quark modern C++26 (Clang 23+ & ld.lld).

set(QUARK_ARCH "" CACHE STRING "Target architecture: amd64, arm64, or rv64")
set(QUARK_LLVM_DIR "" CACHE PATH "LLVM bin directory containing clang, clang++, llvm-ar, llvm-nm, clang-scan-deps")
set(QUARK_LLD "" CACHE FILEPATH "Path to ld.lld")
set(QUARK_OPT_PROFILE "size" CACHE STRING
  "Optimisation profile for Release/RelWithDebInfo: size (-Oz) or speed (-O2)")
set_property(CACHE QUARK_OPT_PROFILE PROPERTY STRINGS size speed)
list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES QUARK_ARCH QUARK_LLVM_DIR QUARK_LLD QUARK_OPT_PROFILE)

if(QUARK_OPT_PROFILE STREQUAL "size")
  set(_quark_opt "-Oz")
elseif(QUARK_OPT_PROFILE STREQUAL "speed")
  set(_quark_opt "-O2")
else()
  message(FATAL_ERROR "QUARK_OPT_PROFILE must be size or speed (got '${QUARK_OPT_PROFILE}')")
endif()

if(NOT QUARK_ARCH MATCHES "^(amd64|arm64|rv64)$")
  message(FATAL_ERROR "QUARK_ARCH must be amd64, arm64, or rv64 (got '${QUARK_ARCH}')")
endif()

# Locate LLVM (prefer Homebrew LLVM on macOS for C++26 + Modules + bare-metal ELF)
if(NOT QUARK_LLVM_DIR)
  foreach(_cand
      "/opt/homebrew/opt/llvm/bin"
      "/usr/local/opt/llvm/bin"
      "/usr/bin")
    if(EXISTS "${_cand}/clang++" AND EXISTS "${_cand}/llvm-ar")
      set(QUARK_LLVM_DIR "${_cand}" CACHE PATH "" FORCE)
      break()
    endif()
  endforeach()
endif()
if(NOT QUARK_LLVM_DIR OR NOT EXISTS "${QUARK_LLVM_DIR}/clang++")
  message(FATAL_ERROR "Could not locate LLVM clang++; set QUARK_LLVM_DIR")
endif()

# Locate ld.lld (may live in LLVM bin or Homebrew lld@* keg)
if(NOT QUARK_LLD)
  file(GLOB _lld_brew_cands "/opt/homebrew/opt/lld*/bin/ld.lld" "/usr/local/opt/lld*/bin/ld.lld")
  list(SORT _lld_brew_cands ORDER DESCENDING)
  foreach(_cand
      "${QUARK_LLVM_DIR}/ld.lld"
      ${_lld_brew_cands}
      "/opt/homebrew/bin/ld.lld"
      "/usr/local/bin/ld.lld"
      "/usr/bin/ld.lld")
    if(EXISTS "${_cand}")
      set(QUARK_LLD "${_cand}" CACHE FILEPATH "" FORCE)
      break()
    endif()
  endforeach()
endif()
if(NOT QUARK_LLD OR NOT EXISTS "${QUARK_LLD}")
  message(FATAL_ERROR "Could not locate ld.lld; install lld or set QUARK_LLD")
endif()

set(CMAKE_SYSTEM_NAME Generic)
include("${CMAKE_CURRENT_LIST_DIR}/arch/${QUARK_ARCH}.cmake")

set(CMAKE_C_COMPILER             "${QUARK_LLVM_DIR}/clang")
set(CMAKE_CXX_COMPILER           "${QUARK_LLVM_DIR}/clang++")
set(CMAKE_ASM_COMPILER           "${QUARK_LLVM_DIR}/clang")
set(CMAKE_CXX_COMPILER_CLANG_SCAN_DEPS "${QUARK_LLVM_DIR}/clang-scan-deps")
set(CMAKE_LINKER                 "${QUARK_LLD}")
set(CMAKE_AR                     "${QUARK_LLVM_DIR}/llvm-ar")
set(CMAKE_RANLIB                 "${QUARK_LLVM_DIR}/llvm-ranlib")
set(CMAKE_NM                     "${QUARK_LLVM_DIR}/llvm-nm")
set(CMAKE_OBJCOPY                "${QUARK_LLVM_DIR}/llvm-objcopy")
set(CMAKE_READELF                "${QUARK_LLVM_DIR}/llvm-readelf")

set(CMAKE_C_COMPILER_TARGET      "${QUARK_CLANG_TRIPLE}")
set(CMAKE_CXX_COMPILER_TARGET    "${QUARK_CLANG_TRIPLE}")
set(CMAKE_ASM_COMPILER_TARGET    "${QUARK_CLANG_TRIPLE}")

set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

set(_cg
  -fvisibility=hidden
  -ffunction-sections
  -fdata-sections
  -fno-omit-frame-pointer
  -fstack-protector-strong
)
set(_warn
  -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion
  -Wshadow -Wswitch-enum -Wunreachable-code -Werror
)

list(JOIN QUARK_ARCH_CFLAGS " " _arch_str)
list(JOIN _cg " " _cg_str)
list(JOIN _warn " " _warn_str)

set(CMAKE_C_FLAGS_INIT
  "-std=c23 -ffreestanding ${_arch_str} ${_cg_str} -Wall -Wextra -Werror")
set(CMAKE_CXX_FLAGS_INIT
  "-std=c++26 -ffreestanding -nostdinc++ -fno-exceptions -fno-rtti -fno-threadsafe-statics -fno-use-cxa-atexit ${_arch_str} ${_cg_str} ${_warn_str}")
set(CMAKE_ASM_FLAGS_INIT
  "${_arch_str} ${_cg_str}")

set(CMAKE_C_FLAGS_DEBUG "-O0 -g" CACHE STRING "")
# FORCE keeps the optimised configurations in step with QUARK_OPT_PROFILE on reconfigure.
set(CMAKE_C_FLAGS_RELEASE "${_quark_opt}" CACHE STRING "" FORCE)
set(CMAKE_C_FLAGS_RELWITHDEBINFO "${_quark_opt} -g" CACHE STRING "" FORCE)

set(CMAKE_CXX_FLAGS_DEBUG "-O0 -g" CACHE STRING "")
set(CMAKE_CXX_FLAGS_RELEASE "${_quark_opt}" CACHE STRING "" FORCE)
set(CMAKE_CXX_FLAGS_RELWITHDEBINFO "${_quark_opt} -g" CACHE STRING "" FORCE)

set(CMAKE_C_LINK_EXECUTABLE   "<CMAKE_LINKER> <LINK_FLAGS> <OBJECTS> -o <TARGET> <LINK_LIBRARIES>")
set(CMAKE_CXX_LINK_EXECUTABLE "<CMAKE_LINKER> <LINK_FLAGS> <OBJECTS> -o <TARGET> <LINK_LIBRARIES>")
