cmake_minimum_required(VERSION 3.16)
project(PacketAnalyzer VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(PACKET_ANALYZER_INCLUDE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/include)

set(PACKET_CORE_SOURCES
    src/pcap_reader.cpp
    src/packet_parser.cpp
)

set(DPI_COMMON_SOURCES
    ${PACKET_CORE_SOURCES}
    src/sni_extractor.cpp
    src/types.cpp
)

set(THREATLENS_FLOW_SOURCES
    src/flow_features.cpp
    src/flow_export.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
    src/sni_extractor.cpp
)

function(configure_packet_target target)
    target_include_directories(${target} PRIVATE ${PACKET_ANALYZER_INCLUDE_DIR})
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
    endif()
endfunction()

# Packet-level parser and summary CLI.
add_executable(packet_analyzer
    src/main.cpp
    ${PACKET_CORE_SOURCES}
)
configure_packet_target(packet_analyzer)

# Full DPI engine: load balancers, fast paths, flow tracking, and rules.
add_executable(dpi_engine
    src/main_dpi.cpp
    src/dpi_engine.cpp
    src/connection_tracker.cpp
    src/fast_path.cpp
    src/load_balancer.cpp
    src/rule_manager.cpp
    ${DPI_COMMON_SOURCES}
)
configure_packet_target(dpi_engine)

if(NOT MSVC)
    find_package(Threads REQUIRED)
    target_link_libraries(dpi_engine PRIVATE Threads::Threads)
endif()

# Educational single-threaded DPI implementation retained from the reference.
add_executable(dpi_simple
    src/main_working.cpp
    ${DPI_COMMON_SOURCES}
)
configure_packet_target(dpi_simple)

# Standalone multi-threaded implementation retained from the reference.
add_executable(dpi_engine_mt
    src/dpi_mt.cpp
    ${DPI_COMMON_SOURCES}
)
configure_packet_target(dpi_engine_mt)

if(NOT MSVC)
    target_link_libraries(dpi_engine_mt PRIVATE Threads::Threads)
endif()

# Milestone-one flow reconstruction and versioned feature export.
add_library(threatlens_flow STATIC ${THREATLENS_FLOW_SOURCES})
configure_packet_target(threatlens_flow)

add_executable(threatlens_analyzer src/threatlens_analyzer.cpp)
target_link_libraries(threatlens_analyzer PRIVATE threatlens_flow)
configure_packet_target(threatlens_analyzer)

enable_testing()
add_executable(flow_tests tests/flow_features_tests.cpp)
target_link_libraries(flow_tests PRIVATE threatlens_flow)
configure_packet_target(flow_tests)
add_test(NAME threatlens_flow_tests COMMAND flow_tests)
