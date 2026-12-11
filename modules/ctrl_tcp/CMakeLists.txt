project(ctrl_tcp)

list(APPEND MODULES_DETECTED ${PROJECT_NAME})
set(MODULES_DETECTED ${MODULES_DETECTED} PARENT_SCOPE)

set(SRCS ctrl_tcp.c comeback_phone/ctrl_tcp_auth.c comeback_phone/ctrl_tcp_audio.c comeback_phone/ctrl_tcp_comeback_phone.c comeback_phone/ctrl_tcp_wire.c tcp_netstring.c netstring/netstring.c)

find_library(SODIUM_LIBRARY NAMES sodium libsodium)
find_path(SODIUM_INCLUDE_DIR NAMES sodium.h)
if(NOT SODIUM_LIBRARY OR NOT SODIUM_INCLUDE_DIR)
    message(FATAL_ERROR
        "libsodium not found (set CMAKE_LIBRARY_PATH and CMAKE_INCLUDE_PATH)")
endif()

if(STATIC)
    add_library(${PROJECT_NAME} OBJECT ${SRCS})
    target_include_directories(${PROJECT_NAME} PRIVATE ${SODIUM_INCLUDE_DIR} ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(${PROJECT_NAME} PUBLIC ${SODIUM_LIBRARY})
else()
    add_library(${PROJECT_NAME} MODULE ${SRCS})
    target_include_directories(${PROJECT_NAME} PRIVATE ${SODIUM_INCLUDE_DIR} ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(${PROJECT_NAME} PRIVATE ${SODIUM_LIBRARY})
endif()
