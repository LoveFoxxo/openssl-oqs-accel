#
# Standalone test build for the fxo modules.
#
#   cmake -S test/fox -B test/fox/build -G Ninja
#   cmake --build test/fox/build
#   ctest --test-dir test/fox/build --output-on-failure
#
# googletest is vendored under external/googletest so the package is
# self-contained: no network access and no preinstalled gtest is required.
#
cmake_minimum_required(VERSION 3.20)
project(fox_tests LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)

get_filename_component(FOX_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)

if(NOT TARGET gtest_main)
  set(GOOGLETEST_VERSION 1.18.0)
  add_subdirectory("${FOX_ROOT}/external/googletest/googletest"
                   "${CMAKE_CURRENT_BINARY_DIR}/googletest-build"
                   EXCLUDE_FROM_ALL)
endif()

file(GLOB FOX_SRC "${FOX_ROOT}/crypto/fox/*/*.c")
add_library(fxo STATIC ${FOX_SRC})
target_include_directories(fxo PUBLIC "${FOX_ROOT}/include")
if(MSVC)
  target_compile_options(fxo PRIVATE /W4)
endif()

add_executable(fox_tests
  test_iso.cpp
  test_sha512x.cpp
  test_big.cpp
  test_lap.cpp
  test_root.cpp
  test_kdf.cpp
  test_sample.cpp
  test_random.cpp
  test_box.cpp)
target_link_libraries(fox_tests PRIVATE fxo gtest_main)

if(WIN32)
  target_link_libraries(fox_tests PRIVATE bcrypt)
endif()

enable_testing()
add_test(NAME fox_tests COMMAND fox_tests)
