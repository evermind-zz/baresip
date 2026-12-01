project(netaudio)

list(APPEND MODULES_DETECTED ${PROJECT_NAME})
set(MODULES_DETECTED ${MODULES_DETECTED} PARENT_SCOPE)

set(SRCS netaudio.c)

if(STATIC)
    add_library(${PROJECT_NAME} OBJECT ${SRCS})
else()
    add_library(${PROJECT_NAME} MODULE ${SRCS})
    target_include_directories(${PROJECT_NAME} PRIVATE /usr/include)
    target_link_libraries(${PROJECT_NAME} PRIVATE sodium)
endif()