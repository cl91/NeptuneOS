project(condrv C)

add_library(condrv SHARED
    condrv.c
    condrv.rc)
target_include_directories(condrv PRIVATE ../inc)

set_module_type(condrv driver)
