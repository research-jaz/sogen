include(ExternalProject)

set(FAST_DECOMP_BUILD_DIR ${CMAKE_CURRENT_BINARY_DIR}/cargo-build)
set(FAST_DECOMP_ARTIFACT_DIR ${FAST_DECOMP_BUILD_DIR}/$<IF:$<CONFIG:Debug>,debug,release>)

set(FAST_DECOMP_RUST_PROJECT_NAME "fast_decomp_bridge")
set(FAST_DECOMP_RUST_LIBNAME "lib${FAST_DECOMP_RUST_PROJECT_NAME}.a")

if(MSVC)
  set(FAST_DECOMP_RUST_LIBNAME "${FAST_DECOMP_RUST_PROJECT_NAME}.lib")
endif()

set(CARGO_TRIPLE)
if(MINGW)
  set(CARGO_TRIPLE "x86_64-pc-windows-gnu")
elseif(WIN32 AND CMAKE_SIZEOF_VOID_P EQUAL 4)
  set(CARGO_TRIPLE "i686-pc-windows-msvc")
endif()

if(CARGO_TRIPLE)
  set(FAST_DECOMP_ARTIFACT_DIR ${FAST_DECOMP_BUILD_DIR}/${CARGO_TRIPLE}/$<IF:$<CONFIG:Debug>,debug,release>)
endif()

set(FAST_DECOMP_RUST_LIB ${FAST_DECOMP_ARTIFACT_DIR}/${FAST_DECOMP_RUST_LIBNAME})

ExternalProject_Add(
  fast-decomp-rust-project
  PREFIX ${CMAKE_CURRENT_BINARY_DIR}
  SOURCE_DIR ${CMAKE_CURRENT_LIST_DIR}
  BINARY_DIR ${CMAKE_CURRENT_LIST_DIR}
  CONFIGURE_COMMAND ""
  BUILD_COMMAND ${CMAKE_COMMAND}
    -DCARGO_COMPONENT=fast-decomp
    -DCARGO_TARGET_DIR=${FAST_DECOMP_BUILD_DIR}
    -DCARGO_MANIFEST_DIR=${CMAKE_CURRENT_LIST_DIR}
    -DCARGO_PROFILE=$<IF:$<CONFIG:Debug>,dev,release>
    -DCARGO_TRIPLE=${CARGO_TRIPLE}
    -DRETRY_SCRIPT=${PROJECT_SOURCE_DIR}/cmake/cargo_build_with_retry.cmake
    -P ${CMAKE_CURRENT_LIST_DIR}/build.cmake
  INSTALL_COMMAND ""
  USES_TERMINAL_CONFIGURE 1
  USES_TERMINAL_BUILD 1
  BUILD_ALWAYS 1
  BUILD_BYPRODUCTS ${FAST_DECOMP_RUST_LIB}
)

add_library(fast-decomp-bridge INTERFACE)
add_dependencies(fast-decomp-bridge fast-decomp-rust-project)
target_include_directories(fast-decomp-bridge INTERFACE "${CMAKE_CURRENT_LIST_DIR}/include")
target_link_libraries(fast-decomp-bridge INTERFACE ${FAST_DECOMP_RUST_LIB})
target_compile_definitions(fast-decomp-bridge INTERFACE SOGEN_ENABLE_FAST_DECOMP=1)

if(UNIX AND NOT APPLE)
  target_link_libraries(fast-decomp-bridge INTERFACE pthread dl m)
endif()

if(MSVC)
  target_link_libraries(fast-decomp-bridge INTERFACE
    ws2_32.lib
    Userenv.lib
    ntdll.lib
    Bcrypt.lib
  )
endif()
