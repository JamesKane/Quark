cmake_minimum_required(VERSION 4.0)

option(QUARK_HOST_BUILD "Build host simulator, tests, and benchmarks instead of bare-metal kernel" OFF)
option(QUARK_ENABLE_SANITIZERS "Enable ASan + UBSan on host builds" OFF)

if(NOT QUARK_HOST_BUILD AND NOT CMAKE_TOOLCHAIN_FILE)
  message(FATAL_ERROR
    "Configure with a preset, e.g. `cmake --preset host`, `cmake --preset arm64`, "
    "`cmake --preset amd64`, or `cmake --preset rv64`")
endif()

project(quark_cpp LANGUAGES C CXX ASM)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_CXX_SCAN_FOR_MODULES ON)

enable_testing()

# ---------------------------------------------------------------------------
# Portable freestanding C++26 kernel modules (compiled identically on host & bare metal)
# ---------------------------------------------------------------------------
file(GLOB_RECURSE QUARK_STD_MODULES CONFIGURE_DEPENDS "src/qstd/*.cppm")
file(GLOB_RECURSE QUARK_ABI_MODULES CONFIGURE_DEPENDS "src/abi/*.cppm")
file(GLOB_RECURSE QUARK_CORE_MODULES CONFIGURE_DEPENDS "src/core/*.cppm")

add_library(quark_std STATIC)
target_sources(quark_std PUBLIC FILE_SET CXX_MODULES FILES ${QUARK_STD_MODULES})

add_library(quark_abi STATIC)
target_sources(quark_abi PUBLIC FILE_SET CXX_MODULES FILES ${QUARK_ABI_MODULES})
target_link_libraries(quark_abi PUBLIC quark_std)

add_library(quark_core STATIC)
target_sources(quark_core PUBLIC FILE_SET CXX_MODULES FILES ${QUARK_CORE_MODULES})
target_link_libraries(quark_core PUBLIC quark_abi quark_std)

# Apply strict kernel C++26 discipline flags on host builds as well
if(QUARK_HOST_BUILD)
  set(_host_kernel_flags
    -fno-exceptions -fno-rtti
    -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion
    -Wshadow -Wswitch-enum -Wunreachable-code -Werror
  )
  if(QUARK_ENABLE_SANITIZERS)
    list(APPEND _host_kernel_flags -fsanitize=address,undefined -fno-omit-frame-pointer)
  endif()

  foreach(_t quark_std quark_abi quark_core)
    target_compile_options(${_t} PRIVATE ${_host_kernel_flags})
  endforeach()

  # Host simulator module (quark.sim)
  file(GLOB_RECURSE QUARK_SIM_MODULES CONFIGURE_DEPENDS "src/sim/*.cppm")
  add_library(quark_sim STATIC src/sim/sim_kernel.cpp)
  target_sources(quark_sim PUBLIC FILE_SET CXX_MODULES FILES ${QUARK_SIM_MODULES})
  target_link_libraries(quark_sim PUBLIC quark_core quark_abi quark_std)
  target_compile_options(quark_sim PRIVATE
    -Wall -Wextra -Wpedantic -Werror
    $<$<BOOL:${QUARK_ENABLE_SANITIZERS}>:-fsanitize=address,undefined -fno-omit-frame-pointer>
  )

  function(quark_add_host_test name source)
    add_executable(${name} ${source})
    target_include_directories(${name} PRIVATE "${CMAKE_SOURCE_DIR}/include")
    target_link_libraries(${name} PRIVATE ${ARGN})
    target_compile_options(${name} PRIVATE
      -Wall -Wextra -Wpedantic -Werror
      $<$<BOOL:${QUARK_ENABLE_SANITIZERS}>:-fsanitize=address,undefined -fno-omit-frame-pointer>
    )
    if(QUARK_ENABLE_SANITIZERS)
      target_link_options(${name} PRIVATE -fsanitize=address,undefined)
    endif()
    add_test(NAME ${name} COMMAND ${name})
  endfunction()

  # Tier 1 benchmark (Swift `quark-bench`); the smoke test runs a few iterations of each.
  add_executable(quark_bench src/bench/main.cpp)
  target_link_libraries(quark_bench PRIVATE quark_sim quark_core quark_abi quark_std)
  target_compile_options(quark_bench PRIVATE -Wall -Wextra -Wpedantic -Werror
    $<$<BOOL:${QUARK_ENABLE_SANITIZERS}>:-fsanitize=address,undefined -fno-omit-frame-pointer>)
  if(QUARK_ENABLE_SANITIZERS)
    target_link_options(quark_bench PRIVATE -fsanitize=address,undefined)
  endif()
  add_test(NAME quark_bench_smoke COMMAND quark_bench --iters 20 --warmup 2)

  quark_add_host_test(quark_std_tests tests/qstd_tests.cpp quark_std)
  quark_add_host_test(quark_abi_tests tests/abi_tests.cpp quark_abi quark_std)
  quark_add_host_test(quark_abi_conformance_tests tests/abi_conformance_tests.cpp quark_abi quark_std)
  quark_add_host_test(quark_frames_tests tests/frames_tests.cpp quark_core quark_abi quark_std)
  quark_add_host_test(quark_range_tree_tests tests/range_tree_tests.cpp quark_core quark_abi quark_std)
  quark_add_host_test(quark_run_queue_tests tests/run_queue_tests.cpp quark_core quark_abi quark_std)
  quark_add_host_test(quark_arena_tests tests/arena_tests.cpp quark_sim quark_core quark_abi quark_std)
  quark_add_host_test(quark_cap_dir_tests tests/cap_dir_tests.cpp quark_sim quark_core quark_abi quark_std)
  quark_add_host_test(quark_sim_hw_tests tests/sim_hw_tests.cpp quark_sim quark_core quark_abi quark_std)
  quark_add_host_test(quark_vertical_slice_tests tests/vertical_slice_tests.cpp quark_sim quark_core quark_abi quark_std)
  quark_add_host_test(quark_ipc_tests tests/ipc_tests.cpp quark_sim quark_core quark_abi quark_std)
  quark_add_host_test(quark_lifecycle_fault_tests tests/lifecycle_fault_tests.cpp quark_sim quark_core quark_abi quark_std)
  quark_add_host_test(quark_trace_tests tests/trace_tests.cpp quark_sim quark_core quark_abi quark_std)
  quark_add_host_test(quark_hw_caps_tests tests/hw_caps_tests.cpp quark_sim quark_core quark_abi quark_std)
  quark_add_host_test(quark_swift_parity_tests tests/swift_parity_tests.cpp quark_sim quark_core quark_abi quark_std)
  quark_add_host_test(quark_kernel_wx_tests tests/kernel_wx_tests.cpp quark_std)
  target_include_directories(quark_kernel_wx_tests PRIVATE "${CMAKE_SOURCE_DIR}/arch/common")
  quark_add_host_test(quark_syscall_abi_tests tests/syscall_abi_tests.cpp quark_std)
  target_include_directories(quark_syscall_abi_tests PRIVATE "${CMAKE_SOURCE_DIR}/arch/common")
  quark_add_host_test(quark_rv64_state_check_tests tests/rv64_state_check_tests.cpp quark_std)
  target_include_directories(quark_rv64_state_check_tests PRIVATE "${CMAKE_SOURCE_DIR}/arch/common")
  quark_add_host_test(quark_k1_k8_boot_tests tests/k1_k8_boot_tests.cpp quark_sim quark_core quark_abi quark_std)
  target_include_directories(quark_k1_k8_boot_tests PRIVATE "${CMAKE_SOURCE_DIR}/arch/common")

  find_package(Python3 COMPONENTS Interpreter)
  if(Python3_FOUND)
    add_test(NAME abi_manifest_check
      COMMAND ${Python3_EXECUTABLE} "${CMAKE_SOURCE_DIR}/tools/gen-abi.py" --check
    )
  endif()

  set(QUARK_HOST_DISCIPLINE_SOURCES
    ${QUARK_STD_MODULES}
    ${QUARK_ABI_MODULES}
    ${QUARK_CORE_MODULES}
    "${CMAKE_SOURCE_DIR}/arch/common/kernel_wx.hpp"
    "${CMAKE_SOURCE_DIR}/arch/common/pci_ecam.hpp"
    "${CMAKE_SOURCE_DIR}/arch/common/smmuv3.hpp"
    "${CMAKE_SOURCE_DIR}/arch/common/vtd.hpp"
    "${CMAKE_SOURCE_DIR}/arch/common/syscall_abi.hpp"
    "${CMAKE_SOURCE_DIR}/arch/common/rv64_state_check.hpp"
    "${CMAKE_SOURCE_DIR}/arch/common/main.cpp"
  )
  add_test(NAME kernel_discipline_check
    COMMAND ${CMAKE_COMMAND}
      "-DSOURCES=${QUARK_HOST_DISCIPLINE_SOURCES}"
      -DSTAMP=${CMAKE_BINARY_DIR}/host_kernel_discipline.stamp
      -P "${CMAKE_SOURCE_DIR}/cmake/CheckKernelDiscipline.cmake"
  )
  return()
endif()

# ---------------------------------------------------------------------------
# Bare-metal kernel build (amd64, arm64, rv64)
# ---------------------------------------------------------------------------

# Freestanding C23 runtime (memcpy/memset/memmove/memcmp, stack protector)
add_library(quark_rt STATIC
  rt/string.c
  rt/stack_protector.c
)

set(QUARK_ARCH_DIR "${CMAKE_SOURCE_DIR}/arch/${QUARK_ARCH}")
set(QUARK_ARCH_EXTRA_SOURCES "")
if(EXISTS "${QUARK_ARCH_DIR}/vectors.S")
  list(APPEND QUARK_ARCH_EXTRA_SOURCES "${QUARK_ARCH_DIR}/vectors.S")
endif()
# Capacity profile: bench-1 (default crossbench) or m0 (K1: 64 MiB RAM, 64 domains, 256 threads).
set(QUARK_CAPACITY_PROFILE "bench-1" CACHE STRING "Kernel arena capacity profile: bench-1 or m0")
set_property(CACHE QUARK_CAPACITY_PROFILE PROPERTY STRINGS bench-1 m0)
if(NOT QUARK_CAPACITY_PROFILE MATCHES "^(bench-1|m0)$")
  message(FATAL_ERROR "QUARK_CAPACITY_PROFILE must be bench-1 or m0 (got '${QUARK_CAPACITY_PROFILE}')")
endif()

# Tracing capacity (docs/05 §4): sessions (0..8; 0 compiles tracing out, so TRACE_OPEN returns
# UNSUPPORTED) and 48-byte records per session ring. The rings are static .bss.
set(QUARK_TRACE_SESSIONS "4" CACHE STRING "Trace session slots, 0..8 (0 = tracing unsupported)")
set(QUARK_TRACE_RING_RECORDS "1024" CACHE STRING "Records per trace session ring")
if(NOT QUARK_TRACE_SESSIONS MATCHES "^[0-8]$")
  message(FATAL_ERROR "QUARK_TRACE_SESSIONS must be 0..8 (got '${QUARK_TRACE_SESSIONS}')")
endif()
if(NOT QUARK_TRACE_RING_RECORDS MATCHES "^[1-9][0-9]*$")
  message(FATAL_ERROR "QUARK_TRACE_RING_RECORDS must be a positive integer (got '${QUARK_TRACE_RING_RECORDS}')")
endif()

# User program embedded in the image:
#   - default: arch/${QUARK_ARCH}/user_smoke.S
#   - `-DQUARK_USER_BLOB=<path.bin>` (arm64: flat PIC <= 16 KiB crossbench blob)
#   - `-DQUARK_INIT_ELF=<path.elf>` + optional `-DQUARK_BOOTFS_IMG=<path.img>` (K8 W^X ELF64 root task, arm64/rv64/amd64)
set(QUARK_USER_BLOB "" CACHE FILEPATH
  "arm64: flat EL0 binary to embed instead of arch/arm64/user_smoke.S (empty = smoke program)")
set(QUARK_INIT_ELF "" CACHE FILEPATH
  "W^X ELF64 root task binary to embed (K8 boot protocol; mutually exclusive with QUARK_USER_BLOB)")
set(QUARK_BOOTFS_IMG "" CACHE FILEPATH
  "optional read-only bootfs archive to embed alongside QUARK_INIT_ELF (K8)")

if(QUARK_INIT_ELF AND QUARK_USER_BLOB)
  message(FATAL_ERROR "Set at most one of QUARK_INIT_ELF and QUARK_USER_BLOB")
endif()

if(QUARK_INIT_ELF)
  if(NOT QUARK_ARCH MATCHES "^(arm64|rv64|amd64)$")
    message(FATAL_ERROR "QUARK_INIT_ELF is supported for QUARK_ARCH=arm64, rv64, or amd64")
  endif()
  get_filename_component(_quark_init_elf "${QUARK_INIT_ELF}" ABSOLUTE)
  if(NOT EXISTS "${_quark_init_elf}" OR IS_DIRECTORY "${_quark_init_elf}")
    message(FATAL_ERROR "QUARK_INIT_ELF '${QUARK_INIT_ELF}' does not exist")
  endif()
  file(SIZE "${_quark_init_elf}" _quark_init_elf_size)
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_quark_init_elf}")
  set(_quark_bootfs_inc "")
  set(_quark_payload_deps "${_quark_init_elf}")
  if(QUARK_BOOTFS_IMG)
    get_filename_component(_quark_bootfs "${QUARK_BOOTFS_IMG}" ABSOLUTE)
    if(NOT EXISTS "${_quark_bootfs}" OR IS_DIRECTORY "${_quark_bootfs}")
      message(FATAL_ERROR "QUARK_BOOTFS_IMG '${QUARK_BOOTFS_IMG}' does not exist")
    endif()
    file(SIZE "${_quark_bootfs}" _quark_bootfs_size)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_quark_bootfs}")
    list(APPEND _quark_payload_deps "${_quark_bootfs}")
    set(_quark_bootfs_inc "    .incbin \"${_quark_bootfs}\"")
    message(STATUS "Embedding K8 init ELF (${QUARK_ARCH}) ${_quark_init_elf} (${_quark_init_elf_size} B) + bootfs ${_quark_bootfs} (${_quark_bootfs_size} B)")
  else()
    message(STATUS "Embedding K8 init ELF (${QUARK_ARCH}) ${_quark_init_elf} (${_quark_init_elf_size} B)")
  endif()
  set(_quark_elf_asm "${CMAKE_BINARY_DIR}/init_elf_payload.S")
  file(CONFIGURE OUTPUT "${_quark_elf_asm}" CONTENT [=[
// Generated by CMake from QUARK_INIT_ELF / QUARK_BOOTFS_IMG (K8 boot payload).
    .section .rodata.boot_payload, "a"
    .balign 16
    .global @QUARK_ARCH@_user_smoke_start
    .global @QUARK_ARCH@_user_smoke_end
@QUARK_ARCH@_user_smoke_start:
@QUARK_ARCH@_user_smoke_end:
    .balign 16
    .global quark_init_elf_start
    .global quark_init_elf_end
quark_init_elf_start:
    .incbin "@_quark_init_elf@"
quark_init_elf_end:
    .balign 16
    .global quark_bootfs_start
    .global quark_bootfs_end
quark_bootfs_start:
@_quark_bootfs_inc@
quark_bootfs_end:
]=] @ONLY)
  set_source_files_properties("${_quark_elf_asm}" PROPERTIES OBJECT_DEPENDS "${_quark_payload_deps}")
  list(APPEND QUARK_ARCH_EXTRA_SOURCES "${_quark_elf_asm}")
elseif(QUARK_USER_BLOB)
  if(NOT QUARK_ARCH STREQUAL "arm64")
    message(FATAL_ERROR "QUARK_USER_BLOB is only supported for QUARK_ARCH=arm64")
  endif()
  get_filename_component(_quark_blob "${QUARK_USER_BLOB}" ABSOLUTE)
  if(NOT EXISTS "${_quark_blob}" OR IS_DIRECTORY "${_quark_blob}")
    message(FATAL_ERROR "QUARK_USER_BLOB '${QUARK_USER_BLOB}' does not exist")
  endif()
  file(SIZE "${_quark_blob}" _quark_blob_size)
  if(_quark_blob_size EQUAL 0 OR _quark_blob_size GREATER 16384)
    message(FATAL_ERROR
      "QUARK_USER_BLOB '${_quark_blob}' is ${_quark_blob_size} bytes (must be 1..16384)")
  endif()
  # Re-run configure (size check) when the blob changes; the object depends on it too.
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_quark_blob}")
  set(_quark_blob_asm "${CMAKE_BINARY_DIR}/user_blob.S")
  file(CONFIGURE OUTPUT "${_quark_blob_asm}" CONTENT [=[
// Generated by CMake from QUARK_USER_BLOB: the embedded EL0 user program.
    .section .rodata.user_smoke, "a"
    .balign 16
    .global arm64_user_smoke_start
    .global arm64_user_smoke_end
arm64_user_smoke_start:
    .incbin "@_quark_blob@"
arm64_user_smoke_end:
]=] @ONLY)
  set_source_files_properties("${_quark_blob_asm}" PROPERTIES OBJECT_DEPENDS "${_quark_blob}")
  list(APPEND QUARK_ARCH_EXTRA_SOURCES "${_quark_blob_asm}")
  message(STATUS "Embedding user blob ${_quark_blob} (${_quark_blob_size} bytes)")
elseif(EXISTS "${QUARK_ARCH_DIR}/user_smoke.S")
  list(APPEND QUARK_ARCH_EXTRA_SOURCES "${QUARK_ARCH_DIR}/user_smoke.S")
endif()
if(EXISTS "${QUARK_ARCH_DIR}/hal.c")
  list(APPEND QUARK_ARCH_EXTRA_SOURCES "${QUARK_ARCH_DIR}/hal.c")
endif()

set(QUARK_ARCH_MAIN "${CMAKE_SOURCE_DIR}/arch/common/main.cpp")
if(EXISTS "${QUARK_ARCH_DIR}/main.cpp")
  set(QUARK_ARCH_MAIN "${QUARK_ARCH_DIR}/main.cpp")
endif()

add_executable(kernel.elf
  ${QUARK_ARCH_DIR}/boot.S
  ${QUARK_ARCH_EXTRA_SOURCES}
  ${QUARK_ARCH_MAIN}
)
set_target_properties(kernel.elf PROPERTIES
  LINKER_LANGUAGE CXX
  LINK_DEPENDS "${QUARK_ARCH_DIR}/link.ld"
)
target_include_directories(kernel.elf PRIVATE
  "${QUARK_ARCH_DIR}/include"
  "${CMAKE_SOURCE_DIR}/arch/common"
)
target_link_libraries(kernel.elf PRIVATE quark_core quark_abi quark_std quark_rt)

# Crossbench boot banner: commit (at configure time) and optimisation profile.
execute_process(
  COMMAND git rev-parse --short HEAD
  WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
  OUTPUT_VARIABLE QUARK_GIT_COMMIT
  OUTPUT_STRIP_TRAILING_WHITESPACE
  ERROR_QUIET
  RESULT_VARIABLE _quark_git_rc)
if(NOT _quark_git_rc EQUAL 0 OR QUARK_GIT_COMMIT STREQUAL "")
  set(QUARK_GIT_COMMIT "unknown")
endif()
target_compile_definitions(kernel.elf PRIVATE
  QUARK_GIT_COMMIT="${QUARK_GIT_COMMIT}"
  QUARK_OPT_PROFILE="${QUARK_OPT_PROFILE}"
  QUARK_TRACE_SESSIONS=${QUARK_TRACE_SESSIONS}
  QUARK_TRACE_RING_RECORDS=${QUARK_TRACE_RING_RECORDS}
  $<$<STREQUAL:${QUARK_CAPACITY_PROFILE},m0>:QUARK_CAPACITY_M0=1>
  $<$<BOOL:${QUARK_INIT_ELF}>:QUARK_INIT_ELF_EMBEDDED=1>
  $<$<BOOL:${QUARK_USER_BLOB}>:QUARK_CUSTOM_USER_BLOB=1>)
target_link_options(kernel.elf PRIVATE
  -T "${QUARK_ARCH_DIR}/link.ld"
  -static
  --gc-sections
  --orphan-handling=error
)

# Post-build verification gates: zero runtime bloat & strict kernel discipline
set(QUARK_KERNEL_CPP_SOURCES
  ${QUARK_STD_MODULES}
  ${QUARK_ABI_MODULES}
  ${QUARK_CORE_MODULES}
  "${CMAKE_SOURCE_DIR}/arch/common/bare_metal_arenas.hpp"
  "${CMAKE_SOURCE_DIR}/arch/common/bare_metal_runtime.hpp"
  "${CMAKE_SOURCE_DIR}/arch/common/kernel_wx.hpp"
  "${CMAKE_SOURCE_DIR}/arch/common/pci_ecam.hpp"
  "${CMAKE_SOURCE_DIR}/arch/common/smmuv3.hpp"
  "${CMAKE_SOURCE_DIR}/arch/common/vtd.hpp"
  "${CMAKE_SOURCE_DIR}/arch/common/syscall_abi.hpp"
  "${CMAKE_SOURCE_DIR}/arch/common/rv64_state_check.hpp"
  "${QUARK_ARCH_MAIN}"
)
add_custom_command(TARGET kernel.elf POST_BUILD
  COMMAND ${CMAKE_COMMAND}
    -DNM=${CMAKE_NM}
    -DREADELF=${CMAKE_READELF}
    -DIMAGE=$<TARGET_FILE:kernel.elf>
    "-DARCHIVES=$<TARGET_FILE:quark_std>;$<TARGET_FILE:quark_abi>;$<TARGET_FILE:quark_core>"
    -P "${CMAKE_SOURCE_DIR}/cmake/CheckNoRuntimeBloat.cmake"
  COMMAND ${CMAKE_COMMAND}
    "-DSOURCES=${QUARK_KERNEL_CPP_SOURCES}"
    -DSTAMP=${CMAKE_BINARY_DIR}/kernel_discipline.stamp
    -P "${CMAKE_SOURCE_DIR}/cmake/CheckKernelDiscipline.cmake"
  COMMENT "Verifying zero C++ runtime bloat (ELF + static libs) and kernel discipline"
  VERBATIM
)

# Automated QEMU boot smoke tests via CTest
if(QUARK_ARCH STREQUAL "amd64")
  find_program(QEMU_BIN qemu-system-x86_64)
  set(QEMU_ARGS -machine q35 -cpu max -m 128M -nographic -no-reboot -kernel $<TARGET_FILE:kernel.elf>)
elseif(QUARK_ARCH STREQUAL "arm64")
  find_program(QEMU_BIN qemu-system-aarch64)
  set(QEMU_ARGS -machine virt -cpu cortex-a76 -m 128M -nographic -no-reboot -kernel $<TARGET_FILE:kernel.elf>)
elseif(QUARK_ARCH STREQUAL "rv64")
  find_program(QEMU_BIN qemu-system-riscv64)
  set(QEMU_ARGS -machine virt -cpu rv64,sstc=on -m 128M -nographic -no-reboot -bios none -kernel $<TARGET_FILE:kernel.elf>)
endif()

if(QEMU_BIN AND QUARK_USER_BLOB)
  # A crossbench blob: the verdict is the halt line (contract section 5).
  add_test(NAME qemu_user_blob_${QUARK_ARCH} COMMAND ${QEMU_BIN} ${QEMU_ARGS})
  set_tests_properties(qemu_user_blob_${QUARK_ARCH} PROPERTIES
    TIMEOUT 60
    PASS_REGULAR_EXPRESSION "QBENCH KERNEL cpp COMMIT .* OPT .* FRAMES [0-9]+ CNTFRQ [0-9]+.*QBENCH EXIT 0000000000000000 INVARIANTS OK"
    FAIL_REGULAR_EXPRESSION "QBENCH FAIL|INVARIANTS FAIL|UNEXPECTED EXCEPTION"
  )
elseif(QEMU_BIN)
  add_test(NAME qemu_boot_smoke_${QUARK_ARCH} COMMAND ${QEMU_BIN} ${QEMU_ARGS})
  if(QUARK_ARCH STREQUAL "arm64")
    set_tests_properties(qemu_boot_smoke_${QUARK_ARCH} PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION "QUARK-ARM64 KERNEL W\\^X OK.*QUARK-ARM64 KERNEL W\\^X PROBE OK.*QUARK-ARM64 EL0 MARK 0x1337/0xCAFE.*QUARK-ARM64 EL0 MARK IPC.*QUARK-ARM64 EL0 MARK ASID\\+FP.*QUARK-ARM64 EL0 MARK FAULT.*QUARK-ARM64 EL0 MARK TIMER.*QUARK-ARM64 EL0 OK.*QUARK-ABI v1 sha256=.*QUARK-CPP26.*BOOT OK.*QBENCH EXIT 0000000000000000 INVARIANTS OK"
      FAIL_REGULAR_EXPRESSION "QUARK-ARM64 KERNEL W\\^X (PROBE )?FAIL|QUARK-ARM64 EL0 FAIL|UNEXPECTED EXCEPTION|QBENCH FAIL"
    )
  elseif(QUARK_ARCH STREQUAL "rv64")
    set_tests_properties(qemu_boot_smoke_${QUARK_ARCH} PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION "QUARK-RV64 KERNEL W\\^X OK.*QUARK-RV64 KERNEL W\\^X PROBE OK.*QUARK-RV64 UMODE MARK 0x1337/0xCAFE.*QUARK-RV64 UMODE MARK IPC.*QUARK-RV64 UMODE MARK ASID\\+FP.*QUARK-RV64 UMODE MARK FAULT.*QUARK-RV64 UMODE MARK TIMER.*QUARK-RV64 UMODE OK.*QUARK-ABI v1 sha256=.*QUARK-CPP26.*BOOT OK"
      FAIL_REGULAR_EXPRESSION "QUARK-RV64 KERNEL W\\^X (PROBE )?FAIL|QUARK-RV64 UMODE FAIL|UNEXPECTED EXCEPTION"
    )
  elseif(QUARK_ARCH STREQUAL "amd64")
    set_tests_properties(qemu_boot_smoke_${QUARK_ARCH} PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION "QUARK-AMD64 KERNEL W\\^X OK.*QUARK-AMD64 KERNEL W\\^X PROBE OK.*QUARK-AMD64 RING3 MARK 0x1337/0xCAFE.*QUARK-AMD64 RING3 MARK IPC.*QUARK-AMD64 RING3 MARK ASID\\+FP.*QUARK-AMD64 RING3 MARK FAULT.*QUARK-AMD64 RING3 MARK TIMER.*QUARK-AMD64 RING3 OK.*QUARK-ABI v1 sha256=.*QUARK-CPP26.*BOOT OK"
      FAIL_REGULAR_EXPRESSION "QUARK-AMD64 KERNEL W\\^X (PROBE )?FAIL|QUARK-AMD64 RING3 FAIL|UNEXPECTED EXCEPTION"
    )
  else()
    set_tests_properties(qemu_boot_smoke_${QUARK_ARCH} PROPERTIES
      TIMEOUT 30
      PASS_REGULAR_EXPRESSION "QUARK-ABI v1 sha256=.*QUARK-CPP26.*BOOT OK"
    )
  endif()
endif()
