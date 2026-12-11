cmake_minimum_required(VERSION 3.16)
project(rustsql_c_client VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

option(RUSTSQL_WITH_TLS "Enable OpenSSL TLS transport support" ON)
option(RUSTSQL_WITH_SQLITE3_DROPIN "Build dual-mode sqlite3 C API drop-in wrapper" ON)
option(RUSTSQL_BUILD_TESTS "Build C/C++ test executables" ON)

add_library(rustsql STATIC
    src/rs_crypto.c
    src/rs_wire.c
    src/rs_sql.c
    src/rs_transport.c
    src/rs_stmt.c
    src/rs_backup.c
)
target_include_directories(rustsql PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(rustsql PRIVATE -Wall -Wextra -Werror)

if(RUSTSQL_WITH_TLS)
    find_package(OpenSSL QUIET)
    if(OpenSSL_FOUND)
        target_compile_definitions(rustsql PUBLIC RUSTSQL_ENABLE_TLS)
        target_link_libraries(rustsql PUBLIC OpenSSL::SSL OpenSSL::Crypto)
    endif()
endif()

if(RUSTSQL_WITH_SQLITE3_DROPIN)
    find_package(SQLite3 QUIET)
    if(SQLite3_FOUND)
        add_library(rustsql_sqlite3 STATIC src/rustsql_sqlite3.c)
        target_include_directories(rustsql_sqlite3 PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
        target_compile_options(rustsql_sqlite3 PRIVATE -Wall -Wextra -Werror)
        if(TARGET SQLite3::SQLite3)
            target_link_libraries(rustsql_sqlite3 PUBLIC rustsql SQLite3::SQLite3)
        else()
            target_link_libraries(rustsql_sqlite3 PUBLIC rustsql SQLite::SQLite3)
        endif()
    endif()
endif()

if(RUSTSQL_BUILD_TESTS)
    add_executable(test_c tests/test_c.c)
    target_link_libraries(test_c PRIVATE rustsql)
    target_compile_options(test_c PRIVATE -Wall -Wextra -Werror)

    add_executable(test_cpp tests/test_cpp.cpp)
    target_link_libraries(test_cpp PRIVATE rustsql)
    target_compile_options(test_cpp PRIVATE -Wall -Wextra -Werror)

    find_package(Threads REQUIRED)
    add_executable(test_failover tests/test_failover.c)
    target_link_libraries(test_failover PRIVATE rustsql Threads::Threads)
    target_compile_options(test_failover PRIVATE -Wall -Wextra -Werror)

    if(TARGET rustsql_sqlite3)
        add_executable(test_sqlite3_dropin tests/test_sqlite3_dropin.c)
        target_link_libraries(test_sqlite3_dropin PRIVATE rustsql_sqlite3)
        target_compile_options(test_sqlite3_dropin PRIVATE -Wall -Wextra -Werror)
    endif()
endif()
