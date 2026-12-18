add_executable(fuzzing-engine-test fuzzing_campaign_test.cpp)

target_link_libraries(fuzzing-engine-test PRIVATE
  fuzzing-engine
  gtest
  gtest_main
)

add_test(NAME fuzzing-engine-test COMMAND fuzzing-engine-test)
set_tests_properties(fuzzing-engine-test PROPERTIES TIMEOUT 30)
sogen_targets_set_folder("tests" fuzzing-engine-test)
sogen_strip_target(fuzzing-engine-test)
