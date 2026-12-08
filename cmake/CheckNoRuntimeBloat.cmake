# Fails if a linked bare-metal kernel image contains C++ heap, exception, RTTI,
# static-local guard, or dynamic global constructor symbols/sections.
#   cmake -DNM=<llvm-nm> -DREADELF=<llvm-readelf> -DIMAGE=<kernel.elf> -P CheckNoRuntimeBloat.cmake

execute_process(
  COMMAND ${NM} --defined-only ${IMAGE}
  OUTPUT_VARIABLE defined_syms
  RESULT_VARIABLE rc_def
)
if(NOT rc_def EQUAL 0)
  message(FATAL_ERROR "llvm-nm (--defined-only) failed on ${IMAGE}")
endif()

execute_process(
  COMMAND ${NM} --undefined-only ${IMAGE}
  OUTPUT_VARIABLE undef_syms
  RESULT_VARIABLE rc_undef
)
if(NOT rc_undef EQUAL 0)
  message(FATAL_ERROR "llvm-nm (--undefined-only) failed on ${IMAGE}")
endif()

set(all_syms "${defined_syms}\n${undef_syms}")

set(forbidden_regex
  "[ \t](_Znw[a-zA-Z0-9_]*|_Zna[a-zA-Z0-9_]*|_Zdl[a-zA-Z0-9_]*|_Zda[a-zA-Z0-9_]*|malloc|calloc|realloc|free|__cxa_throw|__cxa_allocate_exception|__cxa_begin_catch|__cxa_end_catch|__cxa_atexit|__cxa_guard_acquire|__cxa_guard_release|__cxa_pure_virtual|__gxx_personality_v0|_Unwind_[A-Za-z0-9_]*|_ZTI[A-Za-z0-9_]*|_ZTS[A-Za-z0-9_]*|_ZTV[A-Za-z0-9_]*)[\r\n]"
)
string(REGEX MATCHALL "${forbidden_regex}" found "${all_syms}")
if(found)
  string(REGEX REPLACE "[ \t\r\n]+" " " found "${found}")
  message(FATAL_ERROR
    "${IMAGE} contains forbidden C++ runtime/heap/RTTI/exception/vtable symbols:${found}\n"
    "Quark is zero-heap, zero-exception, zero-RTTI, zero-vtable, and zero-dynamic-init.")
endif()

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
endif()
