project(condrv C)

add_library(condrv SHARED
    condrv.c
    condrv.rc)
target_include_directories(condrv PRIVATE ../inc)
target_link_libraries(condrv conhost)

set_module_type(condrv driver)
