project(conutils C)

list(APPEND SOURCE
    outstream.c
    pager.c
    screen.c
    stream.c
    utils.c)

add_library(conutils STATIC ${SOURCE})
target_compile_definitions(conutils PUBLIC UNICODE _UNICODE)
target_include_directories(conutils INTERFACE ${CMAKE_CURRENT_SOURCE_DIR})