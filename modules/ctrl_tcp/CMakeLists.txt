project(ctrl_tcp)

list(APPEND MODULES_DETECTED ${PROJECT_NAME})
set(MODULES_DETECTED ${MODULES_DETECTED} PARENT_SCOPE)

set(SRCS ctrl_tcp.c tcp_netstring.c netstring/netstring.c)

if(STATIC)
    add_library(${PROJECT_NAME} OBJECT ${SRCS})
    target_link_libraries(${PROJECT_NAME} PUBLIC sodium)
else()
    add_library(${PROJECT_NAME} MODULE ${SRCS})
    target_link_libraries(${PROJECT_NAME} PRIVATE sodium)
endif()

