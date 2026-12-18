cmake_minimum_required(VERSION 3.20)
project(course32 LANGUAGES CXX)

find_package(Boost 1.85 CONFIG REQUIRED COMPONENTS json)
find_package(OpenSSL 3 REQUIRED COMPONENTS Crypto)
find_package(CURL REQUIRED)
find_package(Threads REQUIRED)

add_library(course32_crypto src/rc5.cpp src/serpent.cpp src/file_modes.cpp)
target_include_directories(course32_crypto PUBLIC include PRIVATE src)
target_compile_features(course32_crypto PUBLIC cxx_std_20)

add_library(course32_files src/common.cpp src/container.cpp)
target_include_directories(course32_files PUBLIC src)
target_link_libraries(course32_files PUBLIC course32_crypto OpenSSL::Crypto)

add_executable(file_cipher src/file_cipher.cpp)
target_link_libraries(file_cipher PRIVATE course32_crypto)

add_executable(course32_server src/server.cpp)
target_link_libraries(course32_server PRIVATE course32_files Boost::json Threads::Threads)

add_executable(course32_client src/client.cpp src/http_client.cpp)
target_link_libraries(course32_client PRIVATE course32_files Boost::json CURL::libcurl)

include(CTest)
if(BUILD_TESTING)
    add_executable(cipher_vectors tests/cipher_vectors.cpp)
    target_link_libraries(cipher_vectors PRIVATE course32_crypto)
    add_test(NAME cipher_vectors COMMAND cipher_vectors)
endif()

if(BUILD_TESTING)
    add_executable(container_modes tests/container_modes.cpp)
    target_link_libraries(container_modes PRIVATE course32_files)
    add_test(NAME container_modes COMMAND container_modes)
    add_test(NAME integration COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration.sh"
             $<TARGET_FILE:course32_server> $<TARGET_FILE:course32_client>)
    set_tests_properties(integration PROPERTIES TIMEOUT 90)
endif()
