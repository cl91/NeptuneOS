/*++

Copyright (c) 2026  Dr. Chang Liu, PhD.

Module Name:

    condrvhost.h

Abstract:

    Client protocol for condrv.sys.

--*/

#pragma once

#include <ntbasedef.h>

#define IOCTL_CONDRV_SET_CTRL_ROUTINE \
    CTL_CODE(FILE_DEVICE_CONSOLE, 52, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_CONDRV_GET_PROCESS_LIST \
    CTL_CODE(FILE_DEVICE_CONSOLE, 23, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _CONDRV_CTRL_ROUTINE {
    ULONGLONG Routine;
    ULONG GroupId;
    ULONG Reserved;
} CONDRV_CTRL_ROUTINE, *PCONDRV_CTRL_ROUTINE;

typedef struct _CONDRV_CTRL_EVENT {
    ULONG Event;
    ULONG GroupId;
} CONDRV_CTRL_EVENT, *PCONDRV_CTRL_EVENT;
