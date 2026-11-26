cmake_minimum_required(VERSION 3.15)
project(CyberShield VERSION 1.0.0 LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Enable compiler warnings
if(MSVC)
    add_compile_options(/W4 /EHsc /utf-8)
    add_definitions(-D_CRT_SECURE_NO_WARNINGS -DWIN32_LEAN_AND_MEAN)
else()
    add_compile_options(-Wall -Wextra -pedantic)
endif()

# Find Dependencies via vcpkg or system
find_package(nlohmann_json CONFIG QUIET)
find_package(httplib CONFIG QUIET)
find_package(OpenSSL QUIET)
find_package(libpqxx CONFIG QUIET)

# Source files
set(SOURCES
    main.cpp
    database.cpp
    auth.cpp
    phishing.cpp
    password_analyzer.cpp
    vault.cpp
    crypto.cpp
    routes.cpp
)

set(HEADERS
    database.h
    auth.h
    phishing.h
    password_analyzer.h
    vault.h
    crypto.h
    routes.h
)

# Main Executable
add_executable(cybershield_server ${SOURCES} ${HEADERS})

target_include_directories(cybershield_server PRIVATE 
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

# Link Libraries
if(TARGET nlohmann_json::nlohmann_json)
    target_link_libraries(cybershield_server PRIVATE nlohmann_json::nlohmann_json)
endif()

if(TARGET httplib::httplib)
    target_link_libraries(cybershield_server PRIVATE httplib::httplib)
endif()

if(TARGET OpenSSL::Crypto AND TARGET OpenSSL::SSL)
    target_link_libraries(cybershield_server PRIVATE OpenSSL::Crypto OpenSSL::SSL)
    target_compile_definitions(cybershield_server PRIVATE HAVE_OPENSSL=1)
endif()

if(TARGET libpqxx::pqxx)
    target_link_libraries(cybershield_server PRIVATE libpqxx::pqxx)
    target_compile_definitions(cybershield_server PRIVATE HAVE_LIBPQXX=1)
endif()

# Windows Sockets & Cryptography APIs
if(WIN32)
    target_link_libraries(cybershield_server PRIVATE ws2_32 crypt32 bcrypt)
endif()

# Standalone Test Suite Executable
add_executable(cybershield_tests 
    test_runner.cpp
    database.cpp
    auth.cpp
    phishing.cpp
    password_analyzer.cpp
    vault.cpp
    crypto.cpp
)

target_include_directories(cybershield_tests PRIVATE 
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

if(TARGET nlohmann_json::nlohmann_json)
    target_link_libraries(cybershield_tests PRIVATE nlohmann_json::nlohmann_json)
endif()
if(TARGET OpenSSL::Crypto)
    target_link_libraries(cybershield_tests PRIVATE OpenSSL::Crypto)
    target_compile_definitions(cybershield_tests PRIVATE HAVE_OPENSSL=1)
endif()
if(WIN32)
    target_link_libraries(cybershield_tests PRIVATE ws2_32 crypt32 bcrypt)
endif()
