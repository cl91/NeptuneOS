cmake_minimum_required(VERSION 3.12.0)

set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_EXECUTABLE_SUFFIX ".exe")
set(CMAKE_SHARED_LIBRARY_SUFFIX ".dll")

project(win32)

include(${CMAKE_CURRENT_LIST_DIR}/../tools/cmake/mc.cmake)

add_compile_options(
    -Wall
    -nostdinc
    -Wno-incompatible-library-redeclaration
    -Wno-microsoft-anon-tag
    -fasync-exceptions
    --target=${TRIPLE}
    -ferror-limit=0
    -DGIT_HEAD_SHA_SHORT=\"${GIT_HEAD_SHA_SHORT}\"
)

include_directories(
    ${CMAKE_CURRENT_LIST_DIR}/../public/crt/inc
    ${CMAKE_CURRENT_LIST_DIR}/../public/sdk/inc
)

set(CMAKE_C_FLAGS_DEBUG "-g -Xclang -gcodeview -O0 -D_DEBUG -DDBG=1")
set(CMAKE_C_FLAGS_MINSIZEREL "-Os -DNDEBUG")
set(CMAKE_C_FLAGS_RELEASE "-O3 -DNDEBUG")
set(CMAKE_C_FLAGS_RELWITHDEBINFO "-O2 -g -DNDEBUG -Xclang -gcodeview")

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -ftls-model=global-dynamic")
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -nostdinc++")
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_LIBRARIES "")
set(CMAKE_CXX_STANDARD_LIBRARIES "")

set(CMAKE_RC_FLAGS "${CMAKE_RC_FLAGS} /C 65001")

include(${CMAKE_CURRENT_LIST_DIR}/../tools/cmake/spec2def.cmake)

list(APPEND VALID_MODULE_TYPES native driver basedll win32cui win32gui win32dll win32ocx cpl)

function(set_module_type MODULE TYPE)
    cmake_parse_arguments(__module "UNICODE;NTAPI" "IMAGEBASE;ENTRYPOINT" "" ${ARGN})

    if(__module_UNPARSED_ARGUMENTS)
        message(STATUS "set_module_type : unparsed arguments ${__module_UNPARSED_ARGUMENTS}, module : ${MODULE}")
    endif()

    # Check this is a type that we know
    if (NOT TYPE IN_LIST VALID_MODULE_TYPES)
        message(FATAL_ERROR "Unknown type ${TYPE} for module ${MODULE}")
    endif()

    # For native targets and base win32 dlls, we add the NT headers and ntdll link library
    if(__module_NTAPI OR (${TYPE} STREQUAL native) OR
       (${TYPE} STREQUAL driver) OR (${TYPE} STREQUAL basedll))
	target_include_directories(${MODULE} PRIVATE ${CMAKE_SOURCE_DIR}/../public/ndk/inc)
	target_link_options(${MODULE} PRIVATE -nostdlib)
	target_link_directories(${MODULE} PRIVATE ${NDK_LIB_PATH})
	target_link_libraries(${MODULE} ntdll ntdllp)
    endif()

    # For drivers we add the ddk headers and link library
    if(${TYPE} STREQUAL driver)
	target_include_directories(${MODULE} PRIVATE ${CMAKE_SOURCE_DIR}/../public/ddk/inc)
	target_link_directories(${MODULE} PRIVATE ${DDK_LIB_PATH})
	target_link_libraries(${MODULE} wdm)
    endif()

    # For win32 libraries and applications we add the base win32 dlls
    if((${TYPE} STREQUAL win32cui) OR (${TYPE} STREQUAL win32gui) OR (${TYPE} STREQUAL win32dll))
	target_link_libraries(${MODULE} kernel32)
    endif()

    # Set subsystem.
    if((${TYPE} STREQUAL native) OR (${TYPE} STREQUAL driver))
	target_link_options(${MODULE} PRIVATE -Wl,-subsystem:native)
    elseif(${TYPE} STREQUAL win32cui)
	target_link_options(${MODULE} PRIVATE -Wl,-subsystem:console)
    else()
        # The base win32 dlls have WINDOWS_GUI as the PE subsystem
	target_link_options(${MODULE} PRIVATE -Wl,-subsystem:windows)
    endif()

    # Set unicode definitions
    if(__module_UNICODE OR (${TYPE} STREQUAL native) OR
       (${TYPE} STREQUAL driver) OR (${TYPE} STREQUAL basedll))
        target_compile_definitions(${MODULE} PRIVATE UNICODE _UNICODE)
    endif()

    # Set entry point
    if(__module_ENTRYPOINT OR (__module_ENTRYPOINT STREQUAL "0"))
        set_entrypoint(${MODULE} ${__module_ENTRYPOINT})
    elseif((${TYPE} STREQUAL native) OR (${TYPE} STREQUAL basedll))
        set_entrypoint(${MODULE} DllMain 12)
    elseif(${TYPE} STREQUAL driver)
        set_entrypoint(${MODULE} DriverEntry)
    elseif(${TYPE} STREQUAL win32cui)
        if(__module_UNICODE)
            set_entrypoint(${MODULE} wmainCRTStartup)
        else()
            set_entrypoint(${MODULE} mainCRTStartup)
        endif()
    elseif(${TYPE} STREQUAL win32gui)
        if(__module_UNICODE)
            set_entrypoint(${MODULE} wWinMainCRTStartup)
        else()
            set_entrypoint(${MODULE} WinMainCRTStartup)
        endif()
    else()
        set_entrypoint(${MODULE} DllMainCRTStartup 12)
    endif()

    # Set base address
    # Use 'IMAGEBASE default' to skip these set_image_base(), especially for win32dll test files
    if(__module_IMAGEBASE)
        if(NOT ${__module_IMAGEBASE} STREQUAL "default")
            set_image_base(${MODULE} ${__module_IMAGEBASE})
        endif()
    elseif((${TYPE} STREQUAL basedll) OR (${TYPE} STREQUAL win32dll))
        if(DEFINED baseaddress_${MODULE})
            set_image_base(${MODULE} ${baseaddress_${MODULE}})
        else()
            message(STATUS "${MODULE} has no base address")
        endif()
    endif()

    if(${TYPE} STREQUAL driver)
        set_target_properties(${MODULE} PROPERTIES SUFFIX ".sys")
    endif()

    if(${TYPE} STREQUAL win32ocx)
        set_target_properties(${MODULE} PROPERTIES SUFFIX ".ocx")
    endif()

    if(${TYPE} STREQUAL cpl)
        set_target_properties(${MODULE} PROPERTIES SUFFIX ".cpl")
    endif()

    target_link_options(${MODULE} PRIVATE
        --target=${TRIPLE} -fuse-ld=lld-link -Wl,-safeseh:no -Wl,-errorlimit:0)
endfunction()

function(add_rc_deps _target_rc)
    set_source_files_properties(${_target_rc} PROPERTIES OBJECT_DEPENDS "${ARGN}")
endfunction()

add_subdirectory(base)
add_subdirectory(console)
