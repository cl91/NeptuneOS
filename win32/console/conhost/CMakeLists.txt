project(conhost C)

add_library(conhost SHARED
    conhost.c
    conhost.rc)
target_include_directories(conhost PRIVATE ../inc)

set_module_type(conhost native)
spec2def(conhost conhost.spec ${Arch})
set_dll_def(conhost conhost.def)
