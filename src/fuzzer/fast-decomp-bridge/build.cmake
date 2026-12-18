set(target_option)
if(CARGO_TRIPLE)
  set(target_option --target=${CARGO_TRIPLE})
endif()

set(cargo_env ${CMAKE_COMMAND} -E env "CARGO_TARGET_DIR=${CARGO_TARGET_DIR}" --)

execute_process(
  COMMAND ${cargo_env} cargo build --lib --profile ${CARGO_PROFILE} ${target_option} --offline
  WORKING_DIRECTORY ${CARGO_MANIFEST_DIR}
  RESULT_VARIABLE offline_result
)

if(offline_result EQUAL 0)
  return()
endif()

include("${RETRY_SCRIPT}")
