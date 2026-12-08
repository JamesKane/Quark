# Host toolchain for Quark modern C++26 (Homebrew Clang 23+ with C++ Modules).

set(QUARK_LLVM_DIR "" CACHE PATH "LLVM bin directory containing clang++ and clang-scan-deps")
list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES QUARK_LLVM_DIR)

if(NOT QUARK_LLVM_DIR)
  foreach(_cand
      "/opt/homebrew/opt/llvm/bin"
      "/usr/local/opt/llvm/bin"
      "/usr/bin")
    if(EXISTS "${_cand}/clang++" AND EXISTS "${_cand}/clang-scan-deps")
      set(QUARK_LLVM_DIR "${_cand}" CACHE PATH "" FORCE)
      break()
    endif()
  endforeach()
endif()
if(NOT QUARK_LLVM_DIR OR NOT EXISTS "${QUARK_LLVM_DIR}/clang++")
  message(FATAL_ERROR "Could not locate LLVM clang++; set QUARK_LLVM_DIR")
endif()

set(CMAKE_C_COMPILER                   "${QUARK_LLVM_DIR}/clang")
set(CMAKE_CXX_COMPILER                 "${QUARK_LLVM_DIR}/clang++")
set(CMAKE_CXX_COMPILER_CLANG_SCAN_DEPS "${QUARK_LLVM_DIR}/clang-scan-deps")
set(CMAKE_AR                           "${QUARK_LLVM_DIR}/llvm-ar")
set(CMAKE_RANLIB                       "${QUARK_LLVM_DIR}/llvm-ranlib")
set(CMAKE_NM                           "${QUARK_LLVM_DIR}/llvm-nm")

# Ensure Homebrew libc++ is found at link and run time on macOS.
get_filename_component(_llvm_root "${QUARK_LLVM_DIR}" DIRECTORY)
if(APPLE AND EXISTS "${_llvm_root}/lib/c++")
  set(CMAKE_EXE_LINKER_FLAGS_INIT "-L${_llvm_root}/lib/c++ -Wl,-rpath,${_llvm_root}/lib/c++")
endif()
