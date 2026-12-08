# Fails if any bare-metal kernel C++ source uses forbidden constructs:
# virtual dispatch, RTTI (dynamic_cast/typeid), exceptions (throw/try/catch),
# or hosted STL containers/headers.
#   cmake "-DSOURCES=..." -DSTAMP=<stamp> -P CheckKernelDiscipline.cmake

foreach(_source ${SOURCES})
  if(_source MATCHES "\\.(cpp|cppm|hpp|h)$")
    file(READ "${_source}" _text)
    # Strip line comments for simpler checking
    string(REGEX REPLACE "//[^\n]*" "" _clean "${_text}")
    if(_clean MATCHES "(^|[^A-Za-z0-9_])(virtual|dynamic_cast|typeid|throw|catch)([^A-Za-z0-9_]|$)")
      message(FATAL_ERROR
        "${_source}: forbidden keyword '${CMAKE_MATCH_2}' in kernel source.\n"
        "Quark core forbids virtual dispatch, RTTI, and exceptions.")
    endif()
    if(_clean MATCHES "#[ \t]*include[ \t]*<(vector|string|map|unordered_map|set|unordered_set|memory|iostream|fstream|sstream|thread|mutex|exception|stdexcept)>")
      message(FATAL_ERROR
        "${_source}: forbidden hosted STL header <${CMAKE_MATCH_1}> in kernel source.\n"
        "Use freestanding quark.std primitives instead.")
    endif()
  endif()
endforeach()

file(TOUCH "${STAMP}")
