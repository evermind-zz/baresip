project(netaudio)

list(APPEND MODULES_DETECTED ${PROJECT_NAME})
set(MODULES_DETECTED ${MODULES_DETECTED} PARENT_SCOPE)

set(SRCS netaudio.c)

find_library(SODIUM_LIBRARY NAMES sodium libsodium)

if(STATIC)
    # Module objects are linked into the final static binary, so libsodium
    # must be attached here as well (there is no MODULE target to link it to).
    add_library(${PROJECT_NAME} OBJECT ${SRCS})
    target_link_libraries(${PROJECT_NAME} PUBLIC ${SODIUM_LIBRARY})
else()
    add_library(${PROJECT_NAME} MODULE ${SRCS})
    target_include_directories(${PROJECT_NAME} PRIVATE /usr/include)
    target_link_libraries(${PROJECT_NAME} PRIVATE sodium)
endif()