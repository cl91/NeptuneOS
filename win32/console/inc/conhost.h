/*++

Copyright (c) 2026  Dr. Chang Liu, PhD.

Module Name:

    conhost.h

Abstract:

    Private in-process interface between conhost and condrv.

--*/

#pragma once

#include <ntddk.h>

#ifdef CONHOST_EXPORTS
#define CONHOST_API __declspec(dllexport)
#else
#define CONHOST_API __declspec(dllimport)
#endif

typedef struct _CONHOST_OPERATIONS {
    VOID (*InjectInput)(IN PVOID Host, IN const UCHAR *Buffer, IN ULONG Length);
} CONHOST_OPERATIONS, *PCONHOST_OPERATIONS;

CONHOST_API NTSTATUS NTAPI ConhostInitialize(IN PCONHOST_OPERATIONS Operations,
					     IN PVOID Host);
CONHOST_API VOID NTAPI ConhostInputLoop(VOID);
CONHOST_API NTSTATUS NTAPI ConhostWriteText(IN ULONG ScreenId, IN PCSTR Text,
					    IN ULONG Length);
CONHOST_API VOID NTAPI ConhostShutdown(VOID);
BOOLEAN NTAPI DllMain(IN PVOID Module, IN ULONG Reason, IN OPTIONAL PVOID Reserved);
