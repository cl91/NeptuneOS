/*++

Copyright (c) 2026  Dr. Chang Liu, PhD.

Module Name:

    conhost.h

Abstract:

    Private in-process interface between conhost and condrv.

--*/

#pragma once

#include <ntddk.h>

typedef struct _CONHOST_OPERATIONS {
    /* Routines conhost exposes to condrv. These are initialized by conhost during
     * ConhostInitialize. */
    VOID (NTAPI *InputLoop)(VOID);
    NTSTATUS (NTAPI *WriteText)(IN ULONG ScreenId, IN PCSTR Text, IN ULONG Length);
    VOID (NTAPI *Shutdown)(VOID);
    /* Routines condrv exposes to conhost. These are initialized by condrv prior to
     * ConhostInitialize. */
    VOID (NTAPI *InjectInput)(IN PVOID Host, IN const UCHAR *Buffer, IN ULONG Length);
} CONHOST_OPERATIONS, *PCONHOST_OPERATIONS;

typedef NTSTATUS (NTAPI CONHOST_INITIALIZE)(IN PCONHOST_OPERATIONS Operations,
					    IN PVOID Host);
typedef CONHOST_INITIALIZE *PCONHOST_INITIALIZE;
CONHOST_INITIALIZE(ConhostInitialize);

