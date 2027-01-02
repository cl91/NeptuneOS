get_filename_component(_SPEC2DEF_ROOT "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)

function(_spec2def_get_all_specs _out_var)
    get_property(_specs DIRECTORY PROPERTY _SPEC2DEF_ALL_SPEC_FILES)
    if(NOT _specs)
        file(GLOB_RECURSE _specs "${_SPEC2DEF_ROOT}/*.spec")
        list(FILTER _specs EXCLUDE REGEX "/build-[^/]+/")
        list(FILTER _specs EXCLUDE REGEX "/drivers/linux(-firmware)?/")
        list(FILTER _specs EXCLUDE REGEX "/sel4/")
        list(SORT _specs)
        set_property(DIRECTORY PROPERTY _SPEC2DEF_ALL_SPEC_FILES "${_specs}")
    endif()
    set(${_out_var} "${_specs}" PARENT_SCOPE)
endfunction()

function(spec2def _dllname _spec_file _arch)
    cmake_parse_arguments(__spec2def "NO_PRIVATE_WARNINGS;WITH_RELAY" "VERSION" "" ${ARGN})

    # _dllname is the basename of the dll file (ie. ntdll in ntdll.dll)
    if(${_dllname} MATCHES ".*\\.(dll|sys)")
        message(FATAL_ERROR "_dllname is the basename of the dll or sys file.")
    endif()

    # Error out on anything else than spec
    if(NOT ${_spec_file} MATCHES ".*\\.spec")
        message(FATAL_ERROR "spec2def only takes spec files as input.")
    endif()

    if(__spec2def_WITH_RELAY)
        set(__with_relay_arg "--with-tracing")
    endif()

    if(__spec2def_VERSION)
        set(__version_arg "--version=0x${__spec2def_VERSION}")
    endif()

    get_filename_component(__spec_file_path
        "${CMAKE_CURRENT_SOURCE_DIR}/${_spec_file}" ABSOLUTE)
    _spec2def_get_all_specs(__all_specs)
    list(REMOVE_ITEM __all_specs "${__spec_file_path}")
    set(__validation_specs "${__spec_file_path}" ${__all_specs})

    # Generate exports def and C stubs file for the DLL
    add_custom_target(
        spec2def_${_dllname} ALL
        COMMAND ${SPEC2DEF_PATH} --check-forwarders --ms
            -a=${_arch} ${__version_arg} ${__validation_specs}
        COMMAND ${SPEC2DEF_PATH} --ms -n=${_dllname}$<TARGET_FILE_SUFFIX:${_dllname}> -a=${_arch} -d=${CMAKE_CURRENT_BINARY_DIR}/${_dllname}.def -s=${CMAKE_CURRENT_BINARY_DIR}/${_dllname}_stubs.c ${__with_relay_arg} ${__version_arg} ${CMAKE_CURRENT_SOURCE_DIR}/${_spec_file}
        DEPENDS ${__validation_specs}
        VERBATIM
    )

    add_dependencies(${_dllname} spec2def_${_dllname})

    if(_arch STREQUAL "i386")
        # lld omits the @N suffix when making import symbols for forwarded
        # stdcall exports. Provide decorated aliases from the spec metadata.
        set(__import_alias_def
            ${CMAKE_CURRENT_BINARY_DIR}/${_dllname}_import_aliases.def)
        set(__import_alias_lib
            ${CMAKE_CURRENT_BINARY_DIR}/${_dllname}_import_aliases.lib)

        add_custom_command(
            OUTPUT ${__import_alias_def} ${__import_alias_lib}
            COMMAND ${SPEC2DEF_PATH} --ms
                -n=${_dllname}$<TARGET_FILE_SUFFIX:${_dllname}>
                -a=${_arch} --import-aliases
                -d=${__import_alias_def}
                ${CMAKE_CURRENT_SOURCE_DIR}/${_spec_file}
            COMMAND ${CMAKE_DLLTOOL} -m i386
                -d ${__import_alias_def}
                -l ${__import_alias_lib}
            DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/${_spec_file} spec2def_${_dllname}
            VERBATIM
        )

        add_custom_target(
            spec2def_${_dllname}_import_aliases ALL
            DEPENDS ${__import_alias_def} ${__import_alias_lib}
        )

        add_dependencies(${_dllname} spec2def_${_dllname}_import_aliases)
        set_property(TARGET ${_dllname} APPEND PROPERTY
            INTERFACE_LINK_LIBRARIES "${__import_alias_lib}")
    endif()
endfunction()
