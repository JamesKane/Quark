# Fails if a linked bare-metal kernel image OR its static kernel libraries contain
# C++ heap, exception, RTTI, static-local guard, vtable, or dynamic constructor symbols.
#   cmake -DNM=<llvm-nm> -DREADELF=<llvm-readelf> -DIMAGE=<kernel.elf> \
#         "-DARCHIVES=<lib1.a;lib2.a;...>" -P CheckNoRuntimeBloat.cmake

set(forbidden_regex
  "[ \t](_Znw[a-zA-Z0-9_]*|_Zna[a-zA-Z0-9_]*|_Zdl[a-zA-Z0-9_]*|_Zda[a-zA-Z0-9_]*|malloc|calloc|realloc|free|atexit|__cxa_throw|__cxa_allocate_exception|__cxa_begin_catch|__cxa_end_catch|__cxa_atexit|__cxa_guard_acquire|__cxa_guard_release|__cxa_pure_virtual|__gxx_personality_v0|_Unwind_[A-Za-z0-9_]*|_ZTI[A-Za-z0-9_]*|_ZTS[A-Za-z0-9_]*|_ZTV[A-Za-z0-9_]*)[\r\n]"
)

function(check_binary_symbols target_file)
  execute_process(
    COMMAND ${NM} --defined-only ${target_file}
    OUTPUT_VARIABLE defined_syms
    RESULT_VARIABLE rc_def
  )
  if(NOT rc_def EQUAL 0)
    message(FATAL_ERROR "llvm-nm (--defined-only) failed on ${target_file}")
  endif()

  execute_process(
    COMMAND ${NM} --undefined-only ${target_file}
    OUTPUT_VARIABLE undef_syms
    RESULT_VARIABLE rc_undef
  )
  if(NOT rc_undef EQUAL 0)
    message(FATAL_ERROR "llvm-nm (--undefined-only) failed on ${target_file}")
  endif()

  set(all_syms "${defined_syms}\n${undef_syms}")
  string(REGEX MATCHALL "${forbidden_regex}" found "${all_syms}")
  if(found)
    string(REGEX REPLACE "[ \t\r\n]+" " " found "${found}")
    message(FATAL_ERROR
      "${target_file} contains forbidden C++ runtime/heap/RTTI/exception/vtable symbols:${found}\n"
      "Quark is zero-heap, zero-exception, zero-RTTI, zero-vtable, and zero-dynamic-init.")
  endif()
endfunction()

check_binary_symbols("${IMAGE}")

foreach(_arch IN LISTS ARCHIVES)
  if(EXISTS "${_arch}")
    check_binary_symbols("${_arch}")
  endif()
endforeach()

if(READELF)
  execute_process(
    COMMAND ${READELF} -S ${IMAGE}
    OUTPUT_VARIABLE sections
    RESULT_VARIABLE rc_sec
  )
  if(NOT rc_sec EQUAL 0)
    message(FATAL_ERROR "llvm-readelf -S failed on ${IMAGE}")
  endif()
  if(sections MATCHES "\\.(init_array|fini_array|ctors|dtors)[ \t]")
    message(FATAL_ERROR
      "${IMAGE} contains dynamic constructor/destructor sections (.init_array/.fini_array).\n"
      "All bare-metal kernel globals must be constinit or zero-initialized .bss.")
  endif()

  # Enforce small .data so static arenas never silently fall out of .bss into .data
  if(NOT DEFINED MAX_DATA_BYTES)
    set(MAX_DATA_BYTES 4096)
  endif()
  if(sections MATCHES "\\.data[ \t]+PROGBITS[ \t]+[0-9a-fA-F]+[ \t]+[0-9a-fA-F]+[ \t]+([0-9a-fA-F]+)")
    math(EXPR data_bytes "0x${CMAKE_MATCH_1}")
    if(data_bytes GREATER MAX_DATA_BYTES)
      message(FATAL_ERROR
        "${IMAGE} .data section is ${data_bytes} bytes (limit ${MAX_DATA_BYTES}).\n"
        "Static arenas and constinit globals must be zero-initialized so they live in .bss.")
    endif()
  endif()
endif()
