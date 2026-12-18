file(GLOB_RECURSE SRC_FILES CONFIGURE_DEPENDS
  *.cpp
  *.hpp
  *.rc
)

list(SORT SRC_FILES)

add_executable(fuzzer ${SRC_FILES})

sogen_assign_source_group(${SRC_FILES})

if(NOT SOGEN_ENABLE_CLANG_TIDY)
  target_precompile_headers(fuzzer PRIVATE std_include.hpp)
endif()

target_link_libraries(fuzzer PRIVATE
  fuzzing-engine
  windows-emulator
  backend-selection
  cli11
)

option(SOGEN_ENABLE_FAST_DECOMP "Enable upfront static basic-block discovery via fast-decomp" ON)
if(SOGEN_ENABLE_FAST_DECOMP AND NOT MINGW AND NOT CMAKE_SYSTEM_NAME MATCHES "Emscripten" AND
   EXISTS "${PROJECT_SOURCE_DIR}/deps/fast-decomp/Cargo.toml")
  if(NOT CARGO)
    find_program(CARGO cargo)
  endif()
  if(CARGO)
    add_subdirectory(fast-decomp-bridge)
    target_link_libraries(fuzzer PRIVATE fast-decomp-bridge)
  endif()
endif()

if(WIN)
  target_link_libraries(fuzzer PRIVATE shell32)
endif()

sogen_strip_target(fuzzer)
