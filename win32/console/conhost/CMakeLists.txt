project(conhost C)

add_library(conhost SHARED
    conhost.c)
target_include_directories(conhost PRIVATE ../inc)
target_compile_definitions(conhost PRIVATE CONHOST_EXPORTS)

set_module_type(conhost driver ENTRYPOINT DllMain)
set_target_properties(conhost PROPERTIES SUFFIX ".dll")
