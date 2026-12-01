/*
 * Win32 console functions
 *
 * Copyright 1995 Martin von Loewis and Cameron Heide
 * Copyright 1997 Karl Garrison
 * Copyright 1998 John Richardson
 * Copyright 1998 Marcus Meissner
 * Copyright 2001,2002,2004,2005,2010 Eric Pouech
 * Copyright 2001 Alexandre Julliard
 * Copyright 2020 Jacek Caban for CodeWeavers
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

#include <k32.h>
#include <condrv.h>
#include <limits.h>
#include <string.h>

static inline BOOL ConsoleSetNtStatus(NTSTATUS Status)
{
    if (!NT_SUCCESS(Status))
	BaseSetLastNTError(Status);
    return NT_SUCCESS(Status);
}

static CRITICAL_SECTION ConsoleSection;
static CRITICAL_SECTION_DEBUG CritsectDebug = {
    0,
    0,
    &ConsoleSection,
    { &CritsectDebug.ProcessLocksList, &CritsectDebug.ProcessLocksList },
    0,
    0,
};
static CRITICAL_SECTION ConsoleSection = { &CritsectDebug, -1, 0, 0, 0, 0 };

static HANDLE ConsoleConnection;
static ULONG ConsoleFlags;

#define CONSOLE_INPUT_HANDLE 0x01
#define CONSOLE_OUTPUT_HANDLE 0x02
#define CONSOLE_ERROR_HANDLE 0x04

static WCHAR InputExe[MAX_PATH + 1];

typedef struct _CTRL_HANDLER {
    PHANDLER_ROUTINE Func;
    struct _CTRL_HANDLER *Next;
} CTRL_HANDLER, *PCTRL_HANDLER;

static WINAPI BOOL DefaultCtrlHandler(DWORD Type)
{
    if (Type == CTRL_C_EVENT || Type == CTRL_BREAK_EVENT)
	ExitProcess(STATUS_CONTROL_C_EXIT);
    else
	ExitProcess(0);
    return TRUE;
}

VOID ConsoleDevicePath(OUT PWCHAR Buffer, IN ULONG BufferLength, IN PCWSTR Name)
{
    RtlStringCbPrintfW(Buffer, BufferLength, L"\\Device\\ConDrv%lu\\%ws",
		       BaseStaticServerData->ConsoleDriverInstanceId, Name);
}

static CTRL_HANDLER DefaultHandler = { DefaultCtrlHandler, NULL };
static PCTRL_HANDLER CtrlHandlers = &DefaultHandler;
static VOID ResetCtrlHandlers(VOID)
{
    while (CtrlHandlers != &DefaultHandler) {
	PCTRL_HANDLER Handler = CtrlHandlers;
	CtrlHandlers = Handler->Next;
	RtlFreeHeap(GetProcessHeap(), 0, Handler);
    }
}

WINAPI DWORD CtrlRoutine(PVOID Arg);

static BOOL IsClientRequestIoctl(DWORD Code)
{
    switch (Code) {
    case IOCTL_CONDRV_GET_MODE:
    case IOCTL_CONDRV_SET_MODE:
    case IOCTL_CONDRV_WRITE_INPUT:
    case IOCTL_CONDRV_PEEK:
    case IOCTL_CONDRV_GET_INPUT_INFO:
    case IOCTL_CONDRV_SET_INPUT_INFO:
    case IOCTL_CONDRV_FLUSH:
    case IOCTL_CONDRV_GET_INPUT_COUNT:
	return TRUE;
    default:
	return FALSE;
    }
}

static NTSTATUS ConsoleClientRequest(HANDLE Handle, DWORD Code, PVOID InBuff,
				     DWORD InCount, PVOID OutBuff, DWORD OutCount,
				     IO_STATUS_BLOCK *Io)
{
    struct {
	CONDRV_CLIENT_REQUEST Header;
	CHAR Data[248];
    } Buffer;
    PCONDRV_CLIENT_REQUEST Request = &Buffer.Header;
    NTSTATUS Status;

    if (InCount > sizeof(Buffer.Data) &&
	!(Request = RtlAllocateHeap(GetProcessHeap(), 0, sizeof(*Request) + InCount)))
	return STATUS_NOT_SUPPORTED;

    Request->Handle = HandleToULong(Handle);
    Request->Code = Code;
    if (InCount)
	memcpy(Request + 1, InBuff, InCount);
    Status = NtDeviceIoControlFile(ConsoleConnection, NULL, NULL, NULL, Io,
				   IOCTL_CONDRV_CLIENT_REQUEST, Request,
				   sizeof(*Request) + InCount, OutBuff, OutCount);
    if (Request != &Buffer.Header)
	RtlFreeHeap(GetProcessHeap(), 0, Request);
    return Status;
}

static NTSTATUS ConsoleRequest(HANDLE Handle, DWORD Code, PVOID InBuff, DWORD InCount,
			       PVOID OutBuff, DWORD OutCount, IO_STATUS_BLOCK *Io)
{
    NTSTATUS Status = STATUS_NOT_SUPPORTED;

    if (ConsoleConnection && IsClientRequestIoctl(Code))
	Status = ConsoleClientRequest(Handle, Code, InBuff, InCount, OutBuff, OutCount, Io);
    if (Status == STATUS_NOT_SUPPORTED) {
	Io->Status = STATUS_PENDING;
	Status = NtDeviceIoControlFile(Handle, NULL, NULL, NULL, Io, Code, InBuff,
				       InCount, OutBuff, OutCount);
	/* A handle opened for overlapped I/O comes back before the request is done; a
	 * console call waits for it */
	if (Status == STATUS_PENDING) {
	    while (*(volatile NTSTATUS *)&Io->Status == STATUS_PENDING) {
		if (!NT_SUCCESS(NtWaitForSingleObject(Handle, FALSE, NULL)))
		    break;
	    }
	    Status = Io->Status;
	}
    }
    return Status;
}

static BOOL ConsoleIoctl(HANDLE Handle, DWORD Code, PVOID InBuff, DWORD InCount,
			 PVOID OutBuff, DWORD OutCount, DWORD *Read)
{
    IO_STATUS_BLOCK Io;
    NTSTATUS Status;

    Status = ConsoleRequest(Handle, Code, InBuff, InCount, OutBuff, OutCount, &Io);
    switch (Status) {
    case STATUS_SUCCESS:
	if (Read)
	    *Read = Io.Information;
	return TRUE;
    case STATUS_ALERTED:
	if (Read)
	    *Read = Io.Information;
	SetLastError(ERROR_OPERATION_ABORTED);
	return TRUE;
    case STATUS_INVALID_PARAMETER:
	break;
    default:
	Status = STATUS_INVALID_HANDLE;
	break;
    }
    if (Read)
	*Read = 0;
    return ConsoleSetNtStatus(Status);
}

/* map input records to ASCII */
static VOID InputRecordsWtoA(INPUT_RECORD *Buffer, INT Count)
{
    UINT Cp = GetConsoleCP();
    INT i;
    CHAR Ch;

    for (i = 0; i < Count; i++) {
	if (Buffer[i].EventType != KEY_EVENT)
	    continue;
	WideCharToMultiByte(Cp, 0, &Buffer[i].Event.KeyEvent.uChar.UnicodeChar, 1, &Ch, 1,
			    NULL, NULL);
	Buffer[i].Event.KeyEvent.uChar.AsciiChar = Ch;
    }
}

/* map input records to Unicode */
static VOID InputRecordsAtoW(INPUT_RECORD *Buffer, INT Count)
{
    UINT Cp = GetConsoleCP();
    INT i;
    WCHAR Ch;

    for (i = 0; i < Count; i++) {
	if (Buffer[i].EventType != KEY_EVENT)
	    continue;
	MultiByteToWideChar(Cp, 0, &Buffer[i].Event.KeyEvent.uChar.AsciiChar, 1, &Ch, 1);
	Buffer[i].Event.KeyEvent.uChar.UnicodeChar = Ch;
    }
}

/* map char infos to ASCII */
static VOID CharInfoWtoA(UINT Cp, CHAR_INFO *Buffer, INT Count)
{
    CHAR Ch;

    while (Count-- > 0) {
	WideCharToMultiByte(Cp, 0, &Buffer->Char.UnicodeChar, 1, &Ch, 1, NULL, NULL);
	Buffer->Char.AsciiChar = Ch;
	Buffer++;
    }
}

/* map char infos to Unicode */
static VOID CharInfoAtoW(CHAR_INFO *Buffer, INT Count)
{
    UINT Cp = GetConsoleOutputCP();
    WCHAR Ch;

    while (Count-- > 0) {
	MultiByteToWideChar(Cp, 0, &Buffer->Char.AsciiChar, 1, &Ch, 1);
	Buffer->Char.UnicodeChar = Ch;
	Buffer++;
    }
}

/* helper function for GetLargestConsoleWindowSize */
static COORD ConsoleGetLargestWindowSize(HANDLE Handle)
{
    CONDRV_OUTPUT_INFO Info;
    COORD c = { 0, 0 };

    if (!ConsoleIoctl(Handle, IOCTL_CONDRV_GET_OUTPUT_INFO, NULL, 0, &Info, sizeof(Info),
		      NULL))
	return c;

    c.X = Info.MaxWidth;
    c.Y = Info.MaxHeight;

    return c;
}

/* helper function for GetConsoleFontSize */
static COORD ConsoleGetFontSize(HANDLE Handle, DWORD Index)
{
    CONDRV_OUTPUT_INFO Info;
    COORD c = { 0, 0 };

    if (Index >= 1 /* number of console fonts */) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return c;
    }

    if (DeviceIoControl(Handle, IOCTL_CONDRV_GET_OUTPUT_INFO, NULL, 0, &Info,
			sizeof(Info), NULL, NULL)) {
	c.X = Info.FontWidth;
	c.Y = Info.FontHeight;
    } else
	SetLastError(ERROR_INVALID_HANDLE);
    return c;
}

/* helper function for GetConsoleTitle and GetConsoleOriginalTitle */
static DWORD ConsoleGetTitle(PWSTR Title, DWORD Size, BOOLEAN CurrentTitle)
{
    PCONDRV_TITLE_PARAMS Params;
    SIZE_T MaxSize = sizeof(*Params) + (Size - 1) * sizeof(WCHAR);

    if (!Title || !Size)
	return 0;

    if (!(Params = HeapAlloc(GetProcessHeap(), 0, MaxSize)))
	return 0;

    if (ConsoleIoctl(RtlGetCurrentPeb()->ProcessParameters->ConsoleHandle,
		     IOCTL_CONDRV_GET_TITLE, &CurrentTitle, sizeof(CurrentTitle), Params,
		     MaxSize, &Size) &&
	Size >= sizeof(*Params)) {
	Size -= sizeof(*Params);
	memcpy(Title, Params->Buffer, Size);
	Title[Size / sizeof(WCHAR)] = 0;
	Size = Params->TitleLen;
    } else
	Size = 0;

    HeapFree(GetProcessHeap(), 0, Params);
    return Size;
}

static HANDLE CreateConsoleReference(HANDLE Root)
{
    OBJECT_ATTRIBUTES Attr = { sizeof(Attr) };
    UNICODE_STRING String = RTL_CONSTANT_STRING(L"Reference");
    IO_STATUS_BLOCK Iosb;
    HANDLE Handle;
    NTSTATUS Status;

    Attr.RootDirectory = Root;
    Attr.ObjectName = &String;
    Status = NtCreateFile(&Handle,
			  FILE_READ_DATA | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES |
			      FILE_READ_ATTRIBUTES | SYNCHRONIZE,
			  &Attr, &Iosb, NULL, FILE_ATTRIBUTE_NORMAL, 0, FILE_OPEN,
			  FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL,
			  0);
    return ConsoleSetNtStatus(Status) ? Handle : NULL;
}

static VOID RegisterCtrlRoutine(VOID)
{
    CONDRV_CTRL_ROUTINE Ctrl;
    IO_STATUS_BLOCK Io;

    Ctrl.Routine = (ULONG_PTR)CtrlRoutine;
    Ctrl.GroupId = GetCurrentProcessId();
    Ctrl.Reserved = 0;
    NtDeviceIoControlFile(ConsoleConnection, NULL, NULL, NULL, &Io,
			  IOCTL_CONDRV_SET_CTRL_ROUTINE, &Ctrl, sizeof(Ctrl), NULL, 0);
}

static BOOL CreateConsoleConnection(HANDLE Root)
{
    OBJECT_ATTRIBUTES Attr = { sizeof(Attr) };
    UNICODE_STRING String;
    IO_STATUS_BLOCK Iosb;
    NTSTATUS Status;
    WCHAR DevicePath[128];

    if (Root) {
	RtlInitUnicodeString(&String, L"Connection");
    } else {
	ConsoleDevicePath(DevicePath, ARRAYSIZE(DevicePath), L"Connection");
	RtlInitUnicodeString(&String, DevicePath);
    }
    Attr.RootDirectory = Root;
    Attr.ObjectName = &String;
    Status = NtCreateFile(&ConsoleConnection,
			  FILE_WRITE_ATTRIBUTES | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
			  &Attr, &Iosb, NULL, FILE_ATTRIBUTE_NORMAL, 0, FILE_OPEN,
			  FILE_NON_DIRECTORY_FILE, NULL, 0);
    if (!Status && Root)
	RegisterCtrlRoutine();
    return ConsoleSetNtStatus(Status);
}

static BOOL InitConsoleStdHandles(BOOL OverrideAll)
{
    HANDLE StdOut = NULL, StdErr = NULL, Handle;
    OBJECT_ATTRIBUTES Attr = { sizeof(Attr) };
    IO_STATUS_BLOCK Iosb;
    UNICODE_STRING Name;
    NTSTATUS Status;
    WCHAR DevicePath[128];

    Attr.ObjectName = &Name;
    Attr.Attributes = OBJ_INHERIT;

    if (OverrideAll || !GetStdHandle(STD_INPUT_HANDLE)) {
	ConsoleDevicePath(DevicePath, ARRAYSIZE(DevicePath), L"Input");
	RtlInitUnicodeString(&Name, DevicePath);
	Status = NtCreateFile(&Handle,
			      FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE |
				  FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
			      &Attr, &Iosb, NULL, FILE_ATTRIBUTE_NORMAL,
			      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
			      FILE_CREATE,
			      FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
			      NULL, 0);
	if (!ConsoleSetNtStatus(Status))
	    return FALSE;
	ConsoleFlags |= CONSOLE_INPUT_HANDLE;
	SetStdHandle(STD_INPUT_HANDLE, Handle);
    }

    if (!OverrideAll) {
	StdOut = GetStdHandle(STD_OUTPUT_HANDLE);
	StdErr = GetStdHandle(STD_ERROR_HANDLE);
	if (StdOut && StdErr)
	    return TRUE;
    }

    ConsoleDevicePath(DevicePath, ARRAYSIZE(DevicePath), L"Output");
    RtlInitUnicodeString(&Name, DevicePath);
    Status = NtCreateFile(&Handle,
			  FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE |
			      FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
			  &Attr, &Iosb, NULL, FILE_ATTRIBUTE_NORMAL,
			  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
			  FILE_CREATE,
			  FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL,
			  0);
    if (!ConsoleSetNtStatus(Status))
	return FALSE;
    if (!StdOut) {
	ConsoleFlags |= CONSOLE_OUTPUT_HANDLE;
	SetStdHandle(STD_OUTPUT_HANDLE, Handle);
    }

    if (!StdErr) {
	if (!StdOut && !DuplicateHandle(GetCurrentProcess(), Handle, GetCurrentProcess(),
					&Handle, 0, TRUE, DUPLICATE_SAME_ACCESS))
	    return FALSE;
	ConsoleFlags |= CONSOLE_ERROR_HANDLE;
	SetStdHandle(STD_ERROR_HANDLE, Handle);
    }

    return TRUE;
}

static PWSTR AliasWide(PCSTR Str)
{
    UINT Cp = GetConsoleCP();
    PWSTR Ret;
    INT Len;

    if (!Str)
	return NULL;
    Len = MultiByteToWideChar(Cp, 0, Str, -1, NULL, 0);
    if (!(Ret = HeapAlloc(GetProcessHeap(), 0, Len * sizeof(WCHAR))))
	return NULL;
    MultiByteToWideChar(Cp, 0, Str, -1, Ret, Len);
    return Ret;
}

static PCONDRV_ALIAS_RESULT AliasRequest(DWORD Code, PCWSTR Exe,
					 PCWSTR Source, PCWSTR Target,
					 DWORD Capacity)
{
    HANDLE Console = RtlGetCurrentPeb()->ProcessParameters->ConsoleHandle;
    SIZE_T ExeSize = Exe ? wcslen(Exe) * sizeof(WCHAR) : 0;
    SIZE_T SourceSize = Source ? wcslen(Source) * sizeof(WCHAR) : 0;
    SIZE_T TargetSize = Target ? wcslen(Target) * sizeof(WCHAR) : 0;
    SIZE_T Size = offsetof(CONDRV_ALIAS_PARAMS, Buffer) + ExeSize + SourceSize +
		  TargetSize;
    SIZE_T OutSize = offsetof(CONDRV_ALIAS_RESULT, Buffer) + Capacity;
    PCONDRV_ALIAS_PARAMS Params = NULL;
    PCONDRV_ALIAS_RESULT Result;
    DWORD Read = 0;
    BOOL Ret;

    if (!(Result = HeapAlloc(GetProcessHeap(), 0, OutSize))) {
	SetLastError(ERROR_NOT_ENOUGH_MEMORY);
	return NULL;
    }
    if (Code == IOCTL_CONDRV_GET_ALIAS_EXES) {
	Ret = ConsoleIoctl(Console, Code, NULL, 0, Result, OutSize, &Read);
    } else {
	if (!(Params = HeapAlloc(GetProcessHeap(), 0, Size))) {
	    HeapFree(GetProcessHeap(), 0, Result);
	    SetLastError(ERROR_NOT_ENOUGH_MEMORY);
	    return NULL;
	}
	Params->ExeSize = ExeSize;
	Params->SourceSize = SourceSize;
	Params->TargetSize = TargetSize;
	memcpy(Params->Buffer, Exe, ExeSize);
	memcpy((PCHAR)Params->Buffer + ExeSize, Source, SourceSize);
	memcpy((PCHAR)Params->Buffer + ExeSize + SourceSize, Target, TargetSize);
	Ret = ConsoleIoctl(Console, Code, Params, Size, Result, OutSize, &Read);
	HeapFree(GetProcessHeap(), 0, Params);
    }
    if (!Ret || Read < offsetof(CONDRV_ALIAS_RESULT, Buffer)) {
	HeapFree(GetProcessHeap(), 0, Result);
	return NULL;
    }
    return Result;
}

static BOOL AliasAdd(PCWSTR Source, PCWSTR Target, PCWSTR Exe)
{
    HANDLE Console = RtlGetCurrentPeb()->ProcessParameters->ConsoleHandle;
    SIZE_T ExeSize = wcslen(Exe) * sizeof(WCHAR);
    SIZE_T SourceSize = wcslen(Source) * sizeof(WCHAR);
    SIZE_T TargetSize = Target ? wcslen(Target) * sizeof(WCHAR) : 0;
    SIZE_T Size = offsetof(CONDRV_ALIAS_PARAMS, Buffer) + ExeSize + SourceSize +
		  TargetSize;
    PCONDRV_ALIAS_PARAMS Params;
    BOOL Ret;

    if (!(Params = HeapAlloc(GetProcessHeap(), 0, Size))) {
	SetLastError(ERROR_NOT_ENOUGH_MEMORY);
	return FALSE;
    }
    Params->ExeSize = ExeSize;
    Params->SourceSize = SourceSize;
    Params->TargetSize = TargetSize;
    memcpy(Params->Buffer, Exe, ExeSize);
    memcpy((PCHAR)Params->Buffer + ExeSize, Source, SourceSize);
    if (TargetSize)
	memcpy((PCHAR)Params->Buffer + ExeSize + SourceSize, Target, TargetSize);
    Ret = ConsoleIoctl(Console, IOCTL_CONDRV_ADD_ALIAS, Params, Size, NULL, 0, NULL);
    HeapFree(GetProcessHeap(), 0, Params);
    return Ret;
}

static PCONDRV_ALIAS_RESULT AliasList(DWORD Code, PCWSTR Exe)
{
    PCONDRV_ALIAS_RESULT Result;
    DWORD Size;

    if (!(Result = AliasRequest(Code, Exe, NULL, NULL, 0)))
	return NULL;
    Size = Result->Size;
    HeapFree(GetProcessHeap(), 0, Result);
    return AliasRequest(Code, Exe, NULL, NULL, Size);
}

static DWORD AliasListLengthA(DWORD Code, PCWSTR Exe)
{
    PCONDRV_ALIAS_RESULT Result;
    DWORD Len;

    if (!(Result = AliasList(Code, Exe)))
	return 0;
    Len = Result->Size ?
	      WideCharToMultiByte(GetConsoleCP(), 0, Result->Buffer,
				  Result->Size / sizeof(WCHAR), NULL, 0, NULL, NULL) :
	      0;
    HeapFree(GetProcessHeap(), 0, Result);
    return Len;
}

static DWORD AliasListA(DWORD Code, PCWSTR Exe, PCHAR Buffer, DWORD Len)
{
    PCONDRV_ALIAS_RESULT Result;
    DWORD Needed;

    if (!(Result = AliasList(Code, Exe)))
	return 0;
    Needed = Result->Size ?
		 WideCharToMultiByte(GetConsoleCP(), 0, Result->Buffer,
				     Result->Size / sizeof(WCHAR), NULL, 0, NULL, NULL) :
		 0;
    if (Needed > Len) {
	HeapFree(GetProcessHeap(), 0, Result);
	SetLastError(ERROR_BUFFER_OVERFLOW);
	return 0;
    }
    if (Needed)
	WideCharToMultiByte(GetConsoleCP(), 0, Result->Buffer,
			    Result->Size / sizeof(WCHAR), Buffer, Len, NULL, NULL);
    HeapFree(GetProcessHeap(), 0, Result);
    return Needed;
}

static DWORD AliasListW(DWORD Code, PCWSTR Exe, PWSTR Buffer, DWORD Len)
{
    PCONDRV_ALIAS_RESULT Result;
    DWORD Size;

    if (!(Result = AliasRequest(Code, Exe, NULL, NULL, Len)))
	return 0;
    Size = Result->Size;
    if (Size > Len) {
	HeapFree(GetProcessHeap(), 0, Result);
	SetLastError(ERROR_BUFFER_OVERFLOW);
	return 0;
    }
    memcpy(Buffer, Result->Buffer, Size);
    HeapFree(GetProcessHeap(), 0, Result);
    return Size;
}

static BOOL HistoryIoctl(DWORD Code, PCWSTR Exe, ULONG Count, PVOID OutBuff,
			 DWORD OutCount, DWORD *Read)
{
    HANDLE Console = RtlGetCurrentPeb()->ProcessParameters->ConsoleHandle;
    SIZE_T ExeSize = wcslen(Exe) * sizeof(WCHAR);
    SIZE_T Size = offsetof(CONDRV_HISTORY_PARAMS, Exe) + ExeSize;
    PCONDRV_HISTORY_PARAMS Params;
    BOOL Ret;

    if (!(Params = HeapAlloc(GetProcessHeap(), 0, Size))) {
	SetLastError(ERROR_NOT_ENOUGH_MEMORY);
	return FALSE;
    }
    Params->Count = Count;
    memcpy(Params->Exe, Exe, ExeSize);
    Ret = ConsoleIoctl(Console, Code, Params, Size, OutBuff, OutCount, Read);
    HeapFree(GetProcessHeap(), 0, Params);
    return Ret;
}

static PCONDRV_ALIAS_RESULT HistoryGet(PCWSTR Exe, DWORD Capacity)
{
    SIZE_T OutSize = offsetof(CONDRV_ALIAS_RESULT, Buffer) + Capacity;
    PCONDRV_ALIAS_RESULT Result;
    DWORD Read = 0;

    if (!(Result = HeapAlloc(GetProcessHeap(), 0, OutSize))) {
	SetLastError(ERROR_NOT_ENOUGH_MEMORY);
	return NULL;
    }
    if (!HistoryIoctl(IOCTL_CONDRV_GET_HISTORY, Exe, 0, Result, OutSize, &Read) ||
	Read < offsetof(CONDRV_ALIAS_RESULT, Buffer)) {
	HeapFree(GetProcessHeap(), 0, Result);
	return NULL;
    }
    return Result;
}

static PCONDRV_ALIAS_RESULT HistoryGetAll(PCWSTR Exe)
{
    PCONDRV_ALIAS_RESULT Result;
    DWORD Size;

    if (!(Result = HistoryGet(Exe, 0)))
	return NULL;
    Size = Result->Size;
    HeapFree(GetProcessHeap(), 0, Result);
    return HistoryGet(Exe, Size);
}

static DWORD HistoryListA(PCWSTR Exe, PCHAR Buffer, DWORD Len, BOOL Copy)
{
    PCONDRV_ALIAS_RESULT Result;
    DWORD Needed;

    if (!(Result = HistoryGetAll(Exe)))
	return 0;
    Needed = Result->Size ?
		 WideCharToMultiByte(GetConsoleCP(), 0, Result->Buffer,
				     Result->Size / sizeof(WCHAR), NULL, 0, NULL, NULL) :
		 0;
    if (Copy) {
	if (Needed > Len) {
	    HeapFree(GetProcessHeap(), 0, Result);
	    SetLastError(ERROR_BUFFER_OVERFLOW);
	    return 0;
	}
	if (Needed)
	    WideCharToMultiByte(GetConsoleCP(), 0, Result->Buffer,
				Result->Size / sizeof(WCHAR), Buffer, Len, NULL, NULL);
    }
    HeapFree(GetProcessHeap(), 0, Result);
    return Needed;
}

WINAPI BOOL AddConsoleAliasA(LPCSTR Source, LPCSTR Target, LPCSTR Exename)
{
    PWSTR Wsource = AliasWide(Source), Wtarget = AliasWide(Target),
	   Wexe = AliasWide(Exename);
    BOOL Ret = FALSE;

    if ((Source && !Wsource) || (Target && !Wtarget) || (Exename && !Wexe))
	SetLastError(ERROR_NOT_ENOUGH_MEMORY);
    else
	Ret = AddConsoleAliasW(Wsource, Wtarget, Wexe);
    HeapFree(GetProcessHeap(), 0, Wsource);
    HeapFree(GetProcessHeap(), 0, Wtarget);
    HeapFree(GetProcessHeap(), 0, Wexe);
    return Ret;
}

WINAPI BOOL AddConsoleAliasW(LPCWSTR Source, LPCWSTR Target, LPCWSTR Exename)
{
    if (!Source || !*Source || !Exename || !*Exename) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return FALSE;
    }
    return AliasAdd(Source, Target && *Target ? Target : NULL, Exename);
}

WINAPI DECLSPEC_HOTPATCH BOOL AttachConsole(DWORD Pid)
{
    BOOL Ret;

    RtlEnterCriticalSection(&ConsoleSection);

    if (RtlGetCurrentPeb()->ProcessParameters->ConsoleHandle) {
	RtlLeaveCriticalSection(&ConsoleSection);

	SetLastError(ERROR_ACCESS_DENIED);
	return FALSE;
    }

    Ret = CreateConsoleConnection(NULL) &&
	  ConsoleIoctl(ConsoleConnection, IOCTL_CONDRV_BIND_PID, &Pid, sizeof(Pid), NULL,
		       0, NULL);
    if (Ret) {
	RegisterCtrlRoutine();
	RtlGetCurrentPeb()->ProcessParameters->ConsoleHandle = CreateConsoleReference(
	    ConsoleConnection);
	if (RtlGetCurrentPeb()->ProcessParameters->ConsoleHandle) {
	    STARTUPINFOW Si;
	    GetStartupInfoW(&Si);
	    InitConsoleStdHandles(!(Si.dwFlags & STARTF_USESTDHANDLES));
	    ResetCtrlHandlers();
	} else
	    Ret = FALSE;
    }

    if (!Ret)
	FreeConsole();
    RtlLeaveCriticalSection(&ConsoleSection);
    return Ret;
}

static BOOL AllocateConsole(BOOLEAN NoWindow)
{
    STARTUPINFOW StartupInfo;
    RTL_USER_PROCESS_PARAMETERS *ProcessParameters = RtlGetCurrentPeb()->ProcessParameters;
    HANDLE Console = NULL;

    UNREFERENCED_PARAMETER(NoWindow);

    RtlEnterCriticalSection(&ConsoleSection);
    if (ProcessParameters->ConsoleHandle) {
	RtlLeaveCriticalSection(&ConsoleSection);
	SetLastError(ERROR_ACCESS_DENIED);
	return FALSE;
    }

    if (!CreateConsoleConnection(NULL))
	goto error;

    Console = CreateConsoleReference(ConsoleConnection);
    if (!Console)
	goto error;

    GetStartupInfoW(&StartupInfo);
    if (!InitConsoleStdHandles(!(StartupInfo.dwFlags & STARTF_USESTDHANDLES)))
	goto error;

    ProcessParameters->ConsoleHandle = Console;
    ResetCtrlHandlers();
    RtlLeaveCriticalSection(&ConsoleSection);
    return TRUE;

error:
    if (Console)
	NtClose(Console);
    FreeConsole();
    RtlLeaveCriticalSection(&ConsoleSection);
    return FALSE;
}

WINAPI BOOL AllocConsole(VOID)
{
    return AllocateConsole(FALSE);
}

WINAPI DECLSPEC_HOTPATCH HANDLE CreateConsoleScreenBuffer(DWORD Access, DWORD Share,
							  const SECURITY_ATTRIBUTES *Sa,
							  DWORD Flags, PVOID Data)
{
    OBJECT_ATTRIBUTES Attr;
    IO_STATUS_BLOCK Iosb;
    WCHAR DevicePath[128];
    UNICODE_STRING Name;
    HANDLE Handle;
    NTSTATUS Status;

    if (Flags != CONSOLE_TEXTMODE_BUFFER || Data) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return INVALID_HANDLE_VALUE;
    }

    ConsoleDevicePath(DevicePath, ARRAYSIZE(DevicePath), L"ScreenBuffer");
    RtlInitUnicodeString(&Name, DevicePath);
    InitializeObjectAttributes(&Attr, &Name, 0, 0, Sa ? Sa->lpSecurityDescriptor : NULL);
    if (Sa && Sa->bInheritHandle)
	Attr.Attributes |= OBJ_INHERIT;
    Status = NtCreateFile(&Handle, Access | SYNCHRONIZE, &Attr, &Iosb, NULL,
			  FILE_ATTRIBUTE_NORMAL, 0, FILE_OPEN,
			  FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL,
			  0);
    return ConsoleSetNtStatus(Status) ? Handle : INVALID_HANDLE_VALUE;
}

WINAPI DWORD CtrlRoutine(PVOID Arg)
{
    DWORD_PTR Event = (DWORD_PTR)Arg;
    PCTRL_HANDLER Handler;

    if (Event == CTRL_C_EVENT) {
	BOOL CaughtByDbg = TRUE;
	/* First, try to pass the ctrl-C event to the debugger (if any)
	 * If it continues, there's nothing more to do
	 * Otherwise, we need to send the ctrl-C event to the handlers
	 */
	__try {
	    RaiseException(DBG_CONTROL_C, 0, 0, NULL);
	} __except (EXCEPTION_EXECUTE_HANDLER) {
	    CaughtByDbg = FALSE;
	}
	if (CaughtByDbg)
	    return 0;
    }

    if (Event == CTRL_C_EVENT &&
	(RtlGetCurrentPeb()->ProcessParameters->ConsoleFlags & 1))
	return 0;

    RtlEnterCriticalSection(&ConsoleSection);
    for (Handler = CtrlHandlers; Handler; Handler = Handler->Next) {
	if (Handler->Func(Event))
	    break;
    }
    RtlLeaveCriticalSection(&ConsoleSection);
    return 1;
}

WINAPI VOID ExpungeConsoleCommandHistoryA(LPCSTR Exename)
{
    PWSTR Wexe;

    if (!Exename) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return;
    }
    if (!(Wexe = AliasWide(Exename))) {
	SetLastError(ERROR_NOT_ENOUGH_MEMORY);
	return;
    }
    HistoryIoctl(IOCTL_CONDRV_EXPUNGE_HISTORY, Wexe, 0, NULL, 0, NULL);
    HeapFree(GetProcessHeap(), 0, Wexe);
}

WINAPI VOID ExpungeConsoleCommandHistoryW(LPCWSTR Exename)
{
    if (!Exename) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return;
    }
    HistoryIoctl(IOCTL_CONDRV_EXPUNGE_HISTORY, Exename, 0, NULL, 0, NULL);
}

WINAPI DECLSPEC_HOTPATCH BOOL FillConsoleOutputAttribute(HANDLE Handle, WORD Attr,
							 DWORD Length, COORD Coord,
							 DWORD *Written)
{
    CONDRV_FILL_OUTPUT_PARAMS Params;

    if (!Written) {
	SetLastError(ERROR_INVALID_ACCESS);
	return FALSE;
    }

    *Written = 0;

    Params.Mode = CHAR_INFO_MODE_ATTR;
    Params.X = Coord.X;
    Params.Y = Coord.Y;
    Params.Count = Length;
    Params.Wrap = TRUE;
    Params.Ch = 0;
    Params.Attr = Attr;
    return ConsoleIoctl(Handle, IOCTL_CONDRV_FILL_OUTPUT, &Params, sizeof(Params),
			Written, sizeof(*Written), NULL);
}

WINAPI DECLSPEC_HOTPATCH BOOL FillConsoleOutputCharacterA(HANDLE Handle, CHAR Ch,
							  DWORD Length, COORD Coord,
							  DWORD *Written)
{
    WCHAR Wch;

    MultiByteToWideChar(GetConsoleOutputCP(), 0, &Ch, 1, &Wch, 1);
    return FillConsoleOutputCharacterW(Handle, Wch, Length, Coord, Written);
}

WINAPI DECLSPEC_HOTPATCH BOOL FillConsoleOutputCharacterW(HANDLE Handle, WCHAR Ch,
							  DWORD Length, COORD Coord,
							  DWORD *Written)
{
    CONDRV_FILL_OUTPUT_PARAMS Params;

    if (!Written) {
	SetLastError(ERROR_INVALID_ACCESS);
	return FALSE;
    }

    *Written = 0;

    Params.Mode = CHAR_INFO_MODE_TEXT;
    Params.X = Coord.X;
    Params.Y = Coord.Y;
    Params.Count = Length;
    Params.Wrap = TRUE;
    Params.Ch = Ch;
    Params.Attr = 0;
    return ConsoleIoctl(Handle, IOCTL_CONDRV_FILL_OUTPUT, &Params, sizeof(Params),
			Written, sizeof(*Written), NULL);
}

WINAPI DECLSPEC_HOTPATCH BOOL FreeConsole(VOID)
{
    RtlEnterCriticalSection(&ConsoleSection);

    NtClose(ConsoleConnection);
    ConsoleConnection = NULL;
    NtClose(RtlGetCurrentPeb()->ProcessParameters->ConsoleHandle);
    RtlGetCurrentPeb()->ProcessParameters->ConsoleHandle = NULL;

    if (ConsoleFlags & CONSOLE_INPUT_HANDLE)
	NtClose(GetStdHandle(STD_INPUT_HANDLE));
    if (ConsoleFlags & CONSOLE_OUTPUT_HANDLE)
	NtClose(GetStdHandle(STD_OUTPUT_HANDLE));
    if (ConsoleFlags & CONSOLE_ERROR_HANDLE)
	NtClose(GetStdHandle(STD_ERROR_HANDLE));
    ConsoleFlags = 0;
    ResetCtrlHandlers();

    RtlLeaveCriticalSection(&ConsoleSection);
    return TRUE;
}

WINAPI DECLSPEC_HOTPATCH BOOL GenerateConsoleCtrlEvent(DWORD Event, DWORD Group)
{
    CONDRV_CTRL_EVENT CtrlEvent;

    if (Event != CTRL_C_EVENT && Event != CTRL_BREAK_EVENT) {
	return FALSE;
    }

    CtrlEvent.Event = Event;
    CtrlEvent.GroupId = Group;
    return ConsoleIoctl(RtlGetCurrentPeb()->ProcessParameters->ConsoleHandle,
			IOCTL_CONDRV_CTRL_EVENT, &CtrlEvent, sizeof(CtrlEvent), NULL, 0,
			NULL);
}

WINAPI DWORD GetConsoleAliasA(LPCSTR Source, LPSTR Buffer, DWORD Len, LPCSTR Exename)
{
    PCONDRV_ALIAS_RESULT Result = NULL;
    PWSTR Wsource, Wexe;
    DWORD Ret = 0, Needed;

    if (!Source || !Exename) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return 0;
    }
    Wsource = AliasWide(Source);
    Wexe = AliasWide(Exename);
    if (!Wsource || !Wexe)
	SetLastError(ERROR_NOT_ENOUGH_MEMORY);
    else if (Len <= MAXDWORD / sizeof(WCHAR) &&
	     (Result = AliasRequest(IOCTL_CONDRV_GET_ALIAS, Wexe, Wsource, NULL,
				    Len * sizeof(WCHAR)))) {
	if (Result->Size == ~0u) {
	    SetLastError(ERROR_GEN_FAILURE);
	} else {
	    Needed = Result->Size > Len * sizeof(WCHAR) ?
			 MAXDWORD :
			 WideCharToMultiByte(GetConsoleCP(), 0, Result->Buffer,
					     Result->Size / sizeof(WCHAR), NULL, 0, NULL,
					     NULL);
	    if (!Buffer || Needed >= Len) {
		SetLastError(ERROR_INSUFFICIENT_BUFFER);
		Ret = Len * sizeof(WCHAR);
	    } else {
		WideCharToMultiByte(GetConsoleCP(), 0, Result->Buffer,
				    Result->Size / sizeof(WCHAR), Buffer, Len, NULL,
				    NULL);
		Buffer[Needed] = 0;
		Ret = Needed + 1;
	    }
	}
	HeapFree(GetProcessHeap(), 0, Result);
    }
    HeapFree(GetProcessHeap(), 0, Wsource);
    HeapFree(GetProcessHeap(), 0, Wexe);
    return Ret;
}

WINAPI DWORD GetConsoleAliasW(LPCWSTR Source, LPWSTR Buffer, DWORD Len, LPCWSTR Exename)
{
    PCONDRV_ALIAS_RESULT Result;
    DWORD Size;

    if (!Source || !Exename) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return 0;
    }
    if (!(Result = AliasRequest(IOCTL_CONDRV_GET_ALIAS, Exename, Source, NULL, Len)))
	return 0;
    Size = Result->Size;
    if (Size == ~0u) {
	HeapFree(GetProcessHeap(), 0, Result);
	SetLastError(ERROR_GEN_FAILURE);
	return 0;
    }
    if (!Buffer || Len < sizeof(WCHAR) || Size > Len - sizeof(WCHAR)) {
	HeapFree(GetProcessHeap(), 0, Result);
	SetLastError(ERROR_INSUFFICIENT_BUFFER);
	return Len;
    }
    memcpy(Buffer, Result->Buffer, Size);
    Buffer[Size / sizeof(WCHAR)] = 0;
    HeapFree(GetProcessHeap(), 0, Result);
    return Size + sizeof(WCHAR);
}

WINAPI DWORD GetConsoleAliasExesLengthA(VOID)
{
    return AliasListLengthA(IOCTL_CONDRV_GET_ALIAS_EXES, NULL);
}

WINAPI DWORD GetConsoleAliasExesLengthW(VOID)
{
    PCONDRV_ALIAS_RESULT Result;
    DWORD Size;

    if (!(Result = AliasRequest(IOCTL_CONDRV_GET_ALIAS_EXES, NULL, NULL, NULL, 0)))
	return 0;
    Size = Result->Size;
    HeapFree(GetProcessHeap(), 0, Result);
    return Size;
}

WINAPI DWORD GetConsoleAliasesLengthA(LPCSTR Unknown)
{
    PWSTR Wexe;
    DWORD Ret;

    if (!Unknown) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return 0;
    }
    if (!(Wexe = AliasWide(Unknown))) {
	SetLastError(ERROR_NOT_ENOUGH_MEMORY);
	return 0;
    }
    Ret = AliasListLengthA(IOCTL_CONDRV_GET_ALIASES, Wexe);
    HeapFree(GetProcessHeap(), 0, Wexe);
    return Ret;
}

WINAPI DWORD GetConsoleAliasesA(LPSTR Buffer, DWORD Len, LPCSTR Exename)
{
    PWSTR Wexe;
    DWORD Ret;

    if (!Exename) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return 0;
    }
    if (!(Wexe = AliasWide(Exename))) {
	SetLastError(ERROR_NOT_ENOUGH_MEMORY);
	return 0;
    }
    Ret = AliasListA(IOCTL_CONDRV_GET_ALIASES, Wexe, Buffer, Len);
    HeapFree(GetProcessHeap(), 0, Wexe);
    return Ret;
}

WINAPI DWORD GetConsoleAliasExesA(LPSTR Buffer, DWORD Len)
{
    return AliasListA(IOCTL_CONDRV_GET_ALIAS_EXES, NULL, Buffer, Len);
}

WINAPI DWORD GetConsoleAliasesLengthW(LPCWSTR Unknown)
{
    PCONDRV_ALIAS_RESULT Result;
    DWORD Size;

    if (!Unknown) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return 0;
    }
    if (!(Result = AliasRequest(IOCTL_CONDRV_GET_ALIASES, Unknown, NULL, NULL, 0)))
	return 0;
    Size = Result->Size;
    HeapFree(GetProcessHeap(), 0, Result);
    return Size;
}

WINAPI DWORD GetConsoleAliasesW(LPWSTR Buffer, DWORD Len, LPCWSTR Exename)
{
    if (!Exename) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return 0;
    }
    return AliasListW(IOCTL_CONDRV_GET_ALIASES, Exename, Buffer, Len);
}

WINAPI DWORD GetConsoleAliasExesW(LPWSTR Buffer, DWORD Len)
{
    return AliasListW(IOCTL_CONDRV_GET_ALIAS_EXES, NULL, Buffer, Len);
}

WINAPI DWORD GetConsoleCommandHistoryA(LPSTR Buffer, DWORD Len, LPCSTR Exename)
{
    PWSTR Wexe;
    DWORD Ret;

    if (!Exename) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return 0;
    }
    if (!(Wexe = AliasWide(Exename))) {
	SetLastError(ERROR_NOT_ENOUGH_MEMORY);
	return 0;
    }
    Ret = HistoryListA(Wexe, Buffer, Buffer ? Len : 0, TRUE);
    HeapFree(GetProcessHeap(), 0, Wexe);
    return Ret;
}

WINAPI DWORD GetConsoleCommandHistoryW(LPWSTR Buffer, DWORD Len, LPCWSTR Exename)
{
    PCONDRV_ALIAS_RESULT Result;
    DWORD Size;

    if (!Exename) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return 0;
    }
    if (!(Result = HistoryGet(Exename, Buffer ? Len : 0)))
	return 0;
    Size = Result->Size;
    if (Size > (Buffer ? Len : 0)) {
	HeapFree(GetProcessHeap(), 0, Result);
	SetLastError(ERROR_BUFFER_OVERFLOW);
	return 0;
    }
    if (Size)
	memcpy(Buffer, Result->Buffer, Size);
    HeapFree(GetProcessHeap(), 0, Result);
    return Size;
}

WINAPI DWORD GetConsoleCommandHistoryLengthA(LPCSTR Exename)
{
    PWSTR Wexe;
    DWORD Ret;

    if (!Exename) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return 0;
    }
    if (!(Wexe = AliasWide(Exename))) {
	SetLastError(ERROR_NOT_ENOUGH_MEMORY);
	return 0;
    }
    Ret = HistoryListA(Wexe, NULL, 0, FALSE);
    HeapFree(GetProcessHeap(), 0, Wexe);
    return Ret;
}

WINAPI DWORD GetConsoleCommandHistoryLengthW(LPCWSTR Exename)
{
    PCONDRV_ALIAS_RESULT Result;
    DWORD Size;

    if (!Exename) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return 0;
    }
    if (!(Result = HistoryGet(Exename, 0)))
	return 0;
    Size = Result->Size;
    HeapFree(GetProcessHeap(), 0, Result);
    return Size;
}

WINAPI DECLSPEC_HOTPATCH UINT GetConsoleCP(VOID)
{
    CONDRV_INPUT_INFO Info;

    if (!ConsoleIoctl(RtlGetCurrentPeb()->ProcessParameters->ConsoleHandle,
		      IOCTL_CONDRV_GET_INPUT_INFO, NULL, 0, &Info, sizeof(Info), NULL))
	return 0;
    return Info.InputCp;
}

WINAPI DECLSPEC_HOTPATCH BOOL GetConsoleCursorInfo(HANDLE Handle,
						   CONSOLE_CURSOR_INFO *Info)
{
    CONDRV_OUTPUT_INFO CondrvInfo;

    if (!ConsoleIoctl(Handle, IOCTL_CONDRV_GET_OUTPUT_INFO, NULL, 0, &CondrvInfo,
		      sizeof(CondrvInfo), NULL))
	return FALSE;

    if (!Info) {
	SetLastError(ERROR_INVALID_ACCESS);
	return FALSE;
    }

    Info->dwSize = CondrvInfo.CursorSize;
    Info->bVisible = CondrvInfo.CursorVisible;

    return TRUE;
}

WINAPI BOOL GetConsoleDisplayMode(LPDWORD Flags)
{
    /* It is safe to successfully report windowed mode */
    *Flags = 0;
    return TRUE;
}

WINAPI COORD GetConsoleFontSize(HANDLE Handle, DWORD Index)
{
    return ConsoleGetFontSize(Handle, Index);
}

WINAPI DECLSPEC_HOTPATCH DWORD GetConsoleInputExeNameA(DWORD Len, LPSTR Buffer)
{
    DWORD Length;

    RtlEnterCriticalSection(&ConsoleSection);
    Length = WideCharToMultiByte(CP_ACP, 0, InputExe, -1, NULL, 0, NULL, NULL);
    if (!Buffer || Len < Length) {
	SetLastError(ERROR_BUFFER_OVERFLOW);
	Length = Length ? Length : 1;
    } else {
	WideCharToMultiByte(CP_ACP, 0, InputExe, -1, Buffer, Len, NULL, NULL);
	Length = TRUE;
    }
    RtlLeaveCriticalSection(&ConsoleSection);
    return Length;
}

WINAPI DECLSPEC_HOTPATCH DWORD GetConsoleInputExeNameW(DWORD Len, LPWSTR Buffer)
{
    DWORD Length;

    RtlEnterCriticalSection(&ConsoleSection);
    Length = lstrlenW(InputExe);
    if (!Buffer || Len <= Length) {
	SetLastError(ERROR_BUFFER_OVERFLOW);
	Length++;
    } else {
	lstrcpyW(Buffer, InputExe);
	Length = TRUE;
    }
    RtlLeaveCriticalSection(&ConsoleSection);
    return Length;
}

WINAPI DECLSPEC_HOTPATCH BOOL GetConsoleMode(HANDLE Handle, DWORD *Mode)
{
    return ConsoleIoctl(Handle, IOCTL_CONDRV_GET_MODE, NULL, 0, Mode, sizeof(*Mode),
			NULL);
}

WINAPI DECLSPEC_HOTPATCH DWORD GetConsoleOriginalTitleA(LPSTR Title, DWORD Size)
{
    PWSTR Ptr = HeapAlloc(GetProcessHeap(), 0, Size * sizeof(WCHAR));
    DWORD Ret;

    if (!Ptr)
	return 0;

    Ret = GetConsoleOriginalTitleW(Ptr, Size);
    if (Ret)
	WideCharToMultiByte(GetConsoleOutputCP(), 0, Ptr, -1, Title, Size, NULL, NULL);

    HeapFree(GetProcessHeap(), 0, Ptr);
    return Ret;
}

WINAPI DECLSPEC_HOTPATCH DWORD GetConsoleOriginalTitleW(LPWSTR Title, DWORD Size)
{
    return ConsoleGetTitle(Title, Size, FALSE);
}

WINAPI DECLSPEC_HOTPATCH UINT GetConsoleOutputCP(VOID)
{
    CONDRV_INPUT_INFO Info;

    if (!ConsoleIoctl(RtlGetCurrentPeb()->ProcessParameters->ConsoleHandle,
		      IOCTL_CONDRV_GET_INPUT_INFO, NULL, 0, &Info, sizeof(Info), NULL))
	return 0;
    return Info.OutputCp;
}

WINAPI DWORD GetConsoleProcessList(DWORD *List, DWORD Count)
{
    DWORD Saved;
    NTSTATUS Status;
    IO_STATUS_BLOCK Io;

    if (!List || Count < 1) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return 0;
    }

    Saved = *List;
    Status = NtDeviceIoControlFile(RtlGetCurrentPeb()->ProcessParameters->ConsoleHandle,
				   NULL, NULL, NULL, &Io, IOCTL_CONDRV_GET_PROCESS_LIST,
				   NULL, 0, List, Count * sizeof(DWORD));

    if (!Status)
	return Io.Information / sizeof(DWORD);
    if (Status == STATUS_BUFFER_TOO_SMALL || Status == STATUS_BUFFER_OVERFLOW) {
	DWORD Ret = *List;
	*List = Saved;
	return Ret;
    }

    *List = Saved;
    ConsoleSetNtStatus(Status);
    return 0;
}

WINAPI DECLSPEC_HOTPATCH BOOL GetConsoleScreenBufferInfo(HANDLE Handle,
							 CONSOLE_SCREEN_BUFFER_INFO *Info)
{
    CONDRV_OUTPUT_INFO CondrvInfo;

    if (!ConsoleIoctl(Handle, IOCTL_CONDRV_GET_OUTPUT_INFO, NULL, 0, &CondrvInfo,
		      sizeof(CondrvInfo), NULL))
	return FALSE;

    Info->dwSize.X = CondrvInfo.Width;
    Info->dwSize.Y = CondrvInfo.Height;
    Info->dwCursorPosition.X = CondrvInfo.CursorX;
    Info->dwCursorPosition.Y = CondrvInfo.CursorY;
    Info->wAttributes = CondrvInfo.Attr;
    Info->srWindow.Left = CondrvInfo.WinLeft;
    Info->srWindow.Right = CondrvInfo.WinRight;
    Info->srWindow.Top = CondrvInfo.WinTop;
    Info->srWindow.Bottom = CondrvInfo.WinBottom;
    Info->dwMaximumWindowSize.X = min(CondrvInfo.Width, CondrvInfo.MaxWidth);
    Info->dwMaximumWindowSize.Y = min(CondrvInfo.Height, CondrvInfo.MaxHeight);

    return TRUE;
}

WINAPI DECLSPEC_HOTPATCH BOOL
GetConsoleScreenBufferInfoEx(HANDLE Handle, CONSOLE_SCREEN_BUFFER_INFOEX *Info)
{
    CONDRV_OUTPUT_INFO CondrvInfo;

    if (Info->cbSize != sizeof(CONSOLE_SCREEN_BUFFER_INFOEX)) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return FALSE;
    }

    if (!ConsoleIoctl(Handle, IOCTL_CONDRV_GET_OUTPUT_INFO, NULL, 0, &CondrvInfo,
		      sizeof(CondrvInfo), NULL))
	return FALSE;

    Info->dwSize.X = CondrvInfo.Width;
    Info->dwSize.Y = CondrvInfo.Height;
    Info->dwCursorPosition.X = CondrvInfo.CursorX;
    Info->dwCursorPosition.Y = CondrvInfo.CursorY;
    Info->wAttributes = CondrvInfo.Attr;
    Info->srWindow.Left = CondrvInfo.WinLeft;
    Info->srWindow.Top = CondrvInfo.WinTop;
    Info->srWindow.Right = CondrvInfo.WinRight;
    Info->srWindow.Bottom = CondrvInfo.WinBottom;
    Info->dwMaximumWindowSize.X = min(CondrvInfo.Width, CondrvInfo.MaxWidth);
    Info->dwMaximumWindowSize.Y = min(CondrvInfo.Height, CondrvInfo.MaxHeight);
    Info->wPopupAttributes = CondrvInfo.PopupAttr;
    Info->bFullscreenSupported = FALSE;
    memcpy(Info->ColorTable, CondrvInfo.ColorMap, sizeof(Info->ColorTable));
    return TRUE;
}

WINAPI DECLSPEC_HOTPATCH DWORD GetConsoleTitleA(LPSTR Title, DWORD Size)
{
    PWSTR Ptr = HeapAlloc(GetProcessHeap(), 0, sizeof(WCHAR) * Size);
    DWORD Ret;

    if (!Ptr)
	return 0;

    Ret = GetConsoleTitleW(Ptr, Size);
    if (Ret)
	WideCharToMultiByte(GetConsoleOutputCP(), 0, Ptr, -1, Title, Size, NULL, NULL);

    HeapFree(GetProcessHeap(), 0, Ptr);
    return Ret;
}

WINAPI DECLSPEC_HOTPATCH DWORD GetConsoleTitleW(LPWSTR Title, DWORD Size)
{
    return ConsoleGetTitle(Title, Size, TRUE);
}

WINAPI HWND GetConsoleWindow(VOID)
{
    CONDRV_HANDLE Win;
    BOOL Ret;

    Ret = DeviceIoControl(RtlGetCurrentPeb()->ProcessParameters->ConsoleHandle,
			  IOCTL_CONDRV_GET_WINDOW, NULL, 0, &Win, sizeof(Win), NULL,
			  NULL);
    return Ret ? LongToHandle(Win) : NULL;
}

WINAPI BOOL GetCurrentConsoleFontEx(HANDLE Handle, BOOL Maxwindow,
				    CONSOLE_FONT_INFOEX *Info)
{
    DWORD Size;
    struct {
	CONDRV_OUTPUT_INFO Info;
	WCHAR FaceName[LF_FACESIZE - 1];
    } Data;

    if (Info->cbSize != sizeof(CONSOLE_FONT_INFOEX)) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return FALSE;
    }

    if (!DeviceIoControl(Handle, IOCTL_CONDRV_GET_OUTPUT_INFO, NULL, 0, &Data,
			 sizeof(Data), &Size, NULL)) {
	SetLastError(ERROR_INVALID_HANDLE);
	return FALSE;
    }

    Info->nFont = 0;
    if (Maxwindow) {
	Info->dwFontSize.X = min(Data.Info.Width, Data.Info.MaxWidth);
	Info->dwFontSize.Y = min(Data.Info.Height, Data.Info.MaxHeight);
    } else {
	Info->dwFontSize.X = Data.Info.FontWidth;
	Info->dwFontSize.Y = Data.Info.FontHeight;
    }
    Size -= sizeof(Data.Info);
    if (Size)
	memcpy(Info->FaceName, Data.FaceName, Size);
    Info->FaceName[Size / sizeof(WCHAR)] = 0;
    Info->FontFamily = Data.Info.FontPitchFamily;
    Info->FontWeight = Data.Info.FontWeight;
    return TRUE;
}

WINAPI BOOL GetCurrentConsoleFont(HANDLE Handle, BOOL Maxwindow, CONSOLE_FONT_INFO *Info)
{
    BOOL Ret;
    CONSOLE_FONT_INFOEX Res;

    Res.cbSize = sizeof(CONSOLE_FONT_INFOEX);

    Ret = GetCurrentConsoleFontEx(Handle, Maxwindow, &Res);
    if (Ret) {
	Info->nFont = Res.nFont;
	Info->dwFontSize.X = Res.dwFontSize.X;
	Info->dwFontSize.Y = Res.dwFontSize.Y;
    }
    return Ret;
}

WINAPI DECLSPEC_HOTPATCH COORD GetLargestConsoleWindowSize(HANDLE Handle)
{
    return ConsoleGetLargestWindowSize(Handle);
}

WINAPI DECLSPEC_HOTPATCH BOOL GetNumberOfConsoleInputEvents(HANDLE Handle, DWORD *Count)
{
    return ConsoleIoctl(Handle, IOCTL_CONDRV_GET_INPUT_COUNT, NULL, 0, Count,
			sizeof(*Count), NULL);
}

WINAPI BOOL GetNumberOfConsoleMouseButtons(DWORD *Count)
{
    DWORD Buttons;

    if (!ConsoleIoctl(RtlGetCurrentPeb()->ProcessParameters->ConsoleHandle,
		      IOCTL_CONDRV_GET_MOUSE_BUTTONS, NULL, 0, &Buttons, sizeof(Buttons),
		      NULL))
	return FALSE;
    *Count = Buttons;
    return TRUE;
}

WINAPI DECLSPEC_HOTPATCH BOOL PeekConsoleInputA(HANDLE Handle, INPUT_RECORD *Buffer,
						DWORD Length, DWORD *Count)
{
    DWORD Read;

    if (!PeekConsoleInputW(Handle, Buffer, Length, &Read))
	return FALSE;
    InputRecordsWtoA(Buffer, Read);
    if (Count)
	*Count = Read;
    return TRUE;
}

WINAPI DECLSPEC_HOTPATCH BOOL PeekConsoleInputW(HANDLE Handle, INPUT_RECORD *Buffer,
						DWORD Length, DWORD *Count)
{
    DWORD Read;
    if (!ConsoleIoctl(Handle, IOCTL_CONDRV_PEEK, NULL, 0, Buffer,
		      Length * sizeof(*Buffer), &Read))
	return FALSE;
    if (Count)
	*Count = Read / sizeof(*Buffer);
    return TRUE;
}

WINAPI DECLSPEC_HOTPATCH BOOL ReadConsoleOutputAttribute(HANDLE Handle, WORD *Attr,
							 DWORD Length, COORD Coord,
							 DWORD *Count)
{
    CONDRV_OUTPUT_PARAMS Params;
    BOOL Ret;

    if (!Count) {
	SetLastError(ERROR_INVALID_ACCESS);
	return FALSE;
    }

    Params.Mode = CHAR_INFO_MODE_ATTR;
    Params.X = Coord.X;
    Params.Y = Coord.Y;
    Params.Width = 0;
    Ret = ConsoleIoctl(Handle, IOCTL_CONDRV_READ_OUTPUT, &Params, sizeof(Params), Attr,
		       Length * sizeof(*Attr), Count);
    *Count /= sizeof(*Attr);
    return Ret;
}

WINAPI DECLSPEC_HOTPATCH BOOL ReadConsoleOutputCharacterA(HANDLE Handle, LPSTR Buffer,
							  DWORD Length, COORD Coord,
							  DWORD *Count)
{
    DWORD Read;
    BOOL Ret;
    LPWSTR Wptr;

    if (!Count) {
	SetLastError(ERROR_INVALID_ACCESS);
	return FALSE;
    }

    *Count = 0;
    if (!(Wptr = HeapAlloc(GetProcessHeap(), 0, Length * sizeof(WCHAR)))) {
	SetLastError(ERROR_NOT_ENOUGH_MEMORY);
	return FALSE;
    }
    if ((Ret = ReadConsoleOutputCharacterW(Handle, Wptr, Length, Coord, &Read))) {
	Read = WideCharToMultiByte(GetConsoleOutputCP(), 0, Wptr, Read, Buffer, Length,
				   NULL, NULL);
	*Count = Read;
    }
    HeapFree(GetProcessHeap(), 0, Wptr);
    return Ret;
}

WINAPI DECLSPEC_HOTPATCH BOOL ReadConsoleOutputCharacterW(HANDLE Handle, LPWSTR Buffer,
							  DWORD Length, COORD Coord,
							  DWORD *Count)
{
    CONDRV_OUTPUT_PARAMS Params;
    BOOL Ret;

    if (!Count) {
	SetLastError(ERROR_INVALID_ACCESS);
	return FALSE;
    }

    Params.Mode = CHAR_INFO_MODE_TEXT;
    Params.X = Coord.X;
    Params.Y = Coord.Y;
    Params.Width = 0;
    Ret = ConsoleIoctl(Handle, IOCTL_CONDRV_READ_OUTPUT, &Params, sizeof(Params), Buffer,
		       Length * sizeof(*Buffer), Count);
    *Count /= sizeof(*Buffer);
    return Ret;
}

WINAPI DECLSPEC_HOTPATCH BOOL ReadConsoleOutputA(HANDLE Handle, CHAR_INFO *Buffer,
						 COORD Size, COORD Coord,
						 SMALL_RECT *Region)
{
    BOOL Ret;
    INT y;

    Ret = ReadConsoleOutputW(Handle, Buffer, Size, Coord, Region);
    if (Ret && Region->Right >= Region->Left) {
	UINT Cp = GetConsoleOutputCP();
	for (y = 0; y <= Region->Bottom - Region->Top; y++)
	    CharInfoWtoA(Cp, &Buffer[(Coord.Y + y) * Size.X + Coord.X],
			 Region->Right - Region->Left + 1);
    }
    return Ret;
}

WINAPI DECLSPEC_HOTPATCH BOOL ReadConsoleOutputW(HANDLE Handle, CHAR_INFO *Buffer,
						 COORD Size, COORD Coord,
						 SMALL_RECT *Region)
{
    CONDRV_OUTPUT_PARAMS Params;
    ULONG Width, Height, y;
    SMALL_RECT *Result;
    DWORD Count;
    BOOL Ret;

    if (Region->Left > Region->Right || Region->Top > Region->Bottom) {
	SetLastError(ERROR_NOT_ENOUGH_MEMORY);
	return FALSE;
    }
    if (Size.X <= Coord.X || Size.Y <= Coord.Y) {
	Region->Right = Region->Left - 1;
	Region->Bottom = Region->Top - 1;
	SetLastError(ERROR_INVALID_FUNCTION);
	return FALSE;
    }
    Width = min(Region->Right - Region->Left + 1, Size.X - Coord.X);
    Height = min(Region->Bottom - Region->Top + 1, Size.Y - Coord.Y);
    Region->Right = Region->Left + Width - 1;
    Region->Bottom = Region->Top + Height - 1;

    Count = sizeof(*Result) + Width * Height * sizeof(*Buffer);
    if (!(Result = HeapAlloc(GetProcessHeap(), 0, Count))) {
	SetLastError(ERROR_NOT_ENOUGH_MEMORY);
	return FALSE;
    }

    Params.Mode = CHAR_INFO_MODE_TEXTATTR;
    Params.X = Region->Left;
    Params.Y = Region->Top;
    Params.Width = Width;
    if ((Ret = ConsoleIoctl(Handle, IOCTL_CONDRV_READ_OUTPUT, &Params, sizeof(Params),
			    Result, Count, &Count)) &&
	Count) {
	CHAR_INFO *CharInfo = (CHAR_INFO *)(Result + 1);
	*Region = *Result;
	Width = Region->Right - Region->Left + 1;
	Height = Region->Bottom - Region->Top + 1;
	for (y = 0; y < Height; y++)
	    memcpy(&Buffer[(y + Coord.Y) * Size.X + Coord.X], &CharInfo[y * Width],
		   Width * sizeof(*Buffer));
    }
    HeapFree(GetProcessHeap(), 0, Result);
    return Ret;
}

WINAPI DECLSPEC_HOTPATCH BOOL ScrollConsoleScreenBufferA(HANDLE Handle,
							 const SMALL_RECT *Scroll,
							 const SMALL_RECT *Clip,
							 COORD Origin,
							 const CHAR_INFO *Fill)
{
    CHAR_INFO CiW;

    CiW.Attributes = Fill->Attributes;
    MultiByteToWideChar(GetConsoleOutputCP(), 0, &Fill->Char.AsciiChar, 1,
			&CiW.Char.UnicodeChar, 1);

    return ScrollConsoleScreenBufferW(Handle, Scroll, Clip, Origin, &CiW);
}

WINAPI DECLSPEC_HOTPATCH BOOL ScrollConsoleScreenBufferW(HANDLE Handle,
							 const SMALL_RECT *Scroll,
							 const SMALL_RECT *ClipRect,
							 COORD Origin,
							 const CHAR_INFO *Fill)
{
    CONDRV_SCROLL_PARAMS Params;

    Params.Scroll.Left = Scroll->Left;
    Params.Scroll.Top = Scroll->Top;
    Params.Scroll.Right = Scroll->Right;
    Params.Scroll.Bottom = Scroll->Bottom;
    Params.Origin.X = Origin.X;
    Params.Origin.Y = Origin.Y;
    Params.Fill.Char = Fill->Char.UnicodeChar;
    Params.Fill.Attributes = Fill->Attributes;
    if (!ClipRect) {
	Params.Clip.Left = Params.Clip.Top = 0;
	Params.Clip.Right = Params.Clip.Bottom = SHRT_MAX;
    } else {
	Params.Clip.Left = ClipRect->Left;
	Params.Clip.Top = ClipRect->Top;
	Params.Clip.Right = ClipRect->Right;
	Params.Clip.Bottom = ClipRect->Bottom;
    }
    return ConsoleIoctl(Handle, IOCTL_CONDRV_SCROLL, (PVOID)&Params, sizeof(Params),
			NULL, 0, NULL);
}

WINAPI DECLSPEC_HOTPATCH BOOL SetConsoleActiveScreenBuffer(HANDLE Handle)
{
    return ConsoleIoctl(Handle, IOCTL_CONDRV_ACTIVATE, NULL, 0, NULL, 0, NULL);
}

WINAPI DECLSPEC_HOTPATCH BOOL SetConsoleCP(UINT Cp)
{
    CONDRV_INPUT_INFO_PARAMS Params = { SET_CONSOLE_INPUT_INFO_INPUT_CODEPAGE };

    Params.Info.InputCp = Cp;
    return ConsoleIoctl(RtlGetCurrentPeb()->ProcessParameters->ConsoleHandle,
			IOCTL_CONDRV_SET_INPUT_INFO, &Params, sizeof(Params), NULL, 0,
			NULL);
}

WINAPI DECLSPEC_HOTPATCH BOOL SetConsoleCtrlHandler(PHANDLER_ROUTINE Func, BOOL Add)
{
    PCTRL_HANDLER Handler;
    BOOL Ret = FALSE;

    RtlEnterCriticalSection(&ConsoleSection);

    if (!Func) {
	if (Add)
	    RtlGetCurrentPeb()->ProcessParameters->ConsoleFlags |= 1;
	else
	    RtlGetCurrentPeb()->ProcessParameters->ConsoleFlags &= ~1;
	Ret = TRUE;
    } else if (Add) {
	if ((Handler = RtlAllocateHeap(GetProcessHeap(), 0, sizeof(*Handler)))) {
	    Handler->Func = Func;
	    Handler->Next = CtrlHandlers;
	    CtrlHandlers = Handler;
	    Ret = TRUE;
	}
    } else {
	PCTRL_HANDLER *PHandler;

	for (PHandler = &CtrlHandlers; *PHandler; PHandler = &(*PHandler)->Next) {
	    if ((*PHandler)->Func == Func)
		break;
	}
	if (*PHandler && *PHandler != &DefaultHandler) {
	    Handler = *PHandler;
	    *PHandler = Handler->Next;
	    RtlFreeHeap(GetProcessHeap(), 0, Handler);
	    Ret = TRUE;
	} else
	    SetLastError(ERROR_INVALID_PARAMETER);
    }

    RtlLeaveCriticalSection(&ConsoleSection);
    return Ret;
}

WINAPI DECLSPEC_HOTPATCH BOOL SetConsoleCursorInfo(HANDLE Handle,
						   const CONSOLE_CURSOR_INFO *Info)
{
    CONDRV_OUTPUT_INFO_PARAMS Params = { SET_CONSOLE_OUTPUT_INFO_CURSOR_GEOM };

    Params.Info.CursorSize = Info->dwSize;
    Params.Info.CursorVisible = Info->bVisible;
    return ConsoleIoctl(Handle, IOCTL_CONDRV_SET_OUTPUT_INFO, &Params, sizeof(Params),
			NULL, 0, NULL);
}

WINAPI DECLSPEC_HOTPATCH BOOL SetConsoleCursorPosition(HANDLE Handle, COORD Pos)
{
    CONDRV_OUTPUT_INFO_PARAMS Params = { SET_CONSOLE_OUTPUT_INFO_CURSOR_POS };

    Params.Info.CursorX = Pos.X;
    Params.Info.CursorY = Pos.Y;
    return ConsoleIoctl(Handle, IOCTL_CONDRV_SET_OUTPUT_INFO, &Params, sizeof(Params),
			NULL, 0, NULL);
}

WINAPI BOOL SetConsoleDisplayMode(HANDLE Handle, DWORD Flags, COORD *Size)
{
    if (Flags == 1) {
	/* We cannot switch to fullscreen */
	return FALSE;
    }
    return TRUE;
}

WINAPI DECLSPEC_HOTPATCH BOOL SetConsoleInputExeNameA(LPCSTR Name)
{
    if (!Name || !Name[0]) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return FALSE;
    }
    RtlEnterCriticalSection(&ConsoleSection);
    MultiByteToWideChar(CP_ACP, 0, Name, -1, InputExe, ARRAY_SIZE(InputExe));
    RtlLeaveCriticalSection(&ConsoleSection);
    return TRUE;
}

WINAPI DECLSPEC_HOTPATCH BOOL SetConsoleInputExeNameW(LPCWSTR Name)
{
    if (!Name || !Name[0]) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return FALSE;
    }
    RtlEnterCriticalSection(&ConsoleSection);
    lstrcpynW(InputExe, Name, ARRAY_SIZE(InputExe));
    RtlLeaveCriticalSection(&ConsoleSection);
    return TRUE;
}

WINAPI DECLSPEC_HOTPATCH BOOL SetConsoleMode(HANDLE Handle, DWORD Mode)
{
    return ConsoleIoctl(Handle, IOCTL_CONDRV_SET_MODE, &Mode, sizeof(Mode), NULL, 0,
			NULL);
}

WINAPI BOOL SetConsoleNumberOfCommandsA(DWORD Count, LPCSTR Exename)
{
    PWSTR Wexe;
    BOOL Ret;

    if (!Exename) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return FALSE;
    }
    if (!(Wexe = AliasWide(Exename))) {
	SetLastError(ERROR_NOT_ENOUGH_MEMORY);
	return FALSE;
    }
    Ret = HistoryIoctl(IOCTL_CONDRV_SET_HISTORY_COMMANDS, Wexe, Count, NULL, 0, NULL);
    HeapFree(GetProcessHeap(), 0, Wexe);
    return Ret;
}

WINAPI BOOL SetConsoleNumberOfCommandsW(DWORD Count, LPCWSTR Exename)
{
    if (!Exename) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return FALSE;
    }
    return HistoryIoctl(IOCTL_CONDRV_SET_HISTORY_COMMANDS, Exename, Count, NULL, 0, NULL);
}

WINAPI DECLSPEC_HOTPATCH BOOL SetConsoleOutputCP(UINT Cp)
{
    CONDRV_INPUT_INFO_PARAMS Params = { SET_CONSOLE_INPUT_INFO_OUTPUT_CODEPAGE };

    Params.Info.OutputCp = Cp;
    return ConsoleIoctl(RtlGetCurrentPeb()->ProcessParameters->ConsoleHandle,
			IOCTL_CONDRV_SET_INPUT_INFO, &Params, sizeof(Params), NULL, 0,
			NULL);
}

WINAPI DECLSPEC_HOTPATCH BOOL
SetConsoleScreenBufferInfoEx(HANDLE Handle, CONSOLE_SCREEN_BUFFER_INFOEX *Info)
{
    CONDRV_OUTPUT_INFO_PARAMS Params = {
	SET_CONSOLE_OUTPUT_INFO_CURSOR_POS | SET_CONSOLE_OUTPUT_INFO_SIZE |
	SET_CONSOLE_OUTPUT_INFO_ATTR | SET_CONSOLE_OUTPUT_INFO_POPUP_ATTR |
	SET_CONSOLE_OUTPUT_INFO_DISPLAY_WINDOW | SET_CONSOLE_OUTPUT_INFO_MAX_SIZE
    };

    if (Info->cbSize != sizeof(CONSOLE_SCREEN_BUFFER_INFOEX)) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return FALSE;
    }

    Params.Info.Width = Info->dwSize.X;
    Params.Info.Height = Info->dwSize.Y;
    Params.Info.CursorX = Info->dwCursorPosition.X;
    Params.Info.CursorY = Info->dwCursorPosition.Y;
    Params.Info.Attr = Info->wAttributes;
    Params.Info.WinLeft = Info->srWindow.Left;
    Params.Info.WinTop = Info->srWindow.Top;
    Params.Info.WinRight = Info->srWindow.Right;
    Params.Info.WinBottom = Info->srWindow.Bottom;
    Params.Info.PopupAttr = Info->wPopupAttributes;
    Params.Info.MaxWidth = min(Info->dwMaximumWindowSize.X, Info->dwSize.X);
    Params.Info.MaxHeight = min(Info->dwMaximumWindowSize.Y, Info->dwSize.Y);
    return ConsoleIoctl(Handle, IOCTL_CONDRV_SET_OUTPUT_INFO, &Params, sizeof(Params),
			NULL, 0, NULL);
}

WINAPI DECLSPEC_HOTPATCH BOOL SetConsoleScreenBufferSize(HANDLE Handle, COORD Size)
{
    CONDRV_OUTPUT_INFO_PARAMS Params = { SET_CONSOLE_OUTPUT_INFO_SIZE };

    Params.Info.Width = Size.X;
    Params.Info.Height = Size.Y;
    return ConsoleIoctl(Handle, IOCTL_CONDRV_SET_OUTPUT_INFO, &Params, sizeof(Params),
			NULL, 0, NULL);
}

WINAPI DECLSPEC_HOTPATCH BOOL SetConsoleTextAttribute(HANDLE Handle, WORD Attr)
{
    CONDRV_OUTPUT_INFO_PARAMS Params = { SET_CONSOLE_OUTPUT_INFO_ATTR };

    Params.Info.Attr = Attr;
    return ConsoleIoctl(Handle, IOCTL_CONDRV_SET_OUTPUT_INFO, &Params, sizeof(Params),
			NULL, 0, NULL);
}

WINAPI BOOL SetConsoleTitleA(LPCSTR Title)
{
    LPWSTR TitleW;
    BOOL Ret;
    DWORD Len = MultiByteToWideChar(GetConsoleOutputCP(), 0, Title, -1, NULL, 0);
    if (!(TitleW = HeapAlloc(GetProcessHeap(), 0, Len * sizeof(WCHAR))))
	return FALSE;
    MultiByteToWideChar(GetConsoleOutputCP(), 0, Title, -1, TitleW, Len);
    Ret = SetConsoleTitleW(TitleW);
    HeapFree(GetProcessHeap(), 0, TitleW);
    return Ret;
}

WINAPI DECLSPEC_HOTPATCH BOOL SetConsoleTitleW(LPCWSTR Title)
{
    return ConsoleIoctl(RtlGetCurrentPeb()->ProcessParameters->ConsoleHandle,
			IOCTL_CONDRV_SET_TITLE, (PVOID)Title,
			lstrlenW(Title) * sizeof(WCHAR), NULL, 0, NULL);
}

WINAPI DECLSPEC_HOTPATCH BOOL SetConsoleWindowInfo(HANDLE Handle, BOOL Absolute,
						   const SMALL_RECT *Window)
{
    CONDRV_OUTPUT_INFO_PARAMS Params = { SET_CONSOLE_OUTPUT_INFO_DISPLAY_WINDOW };
    SMALL_RECT Rect = *Window;

    if (!Absolute) {
	CONSOLE_SCREEN_BUFFER_INFO Info;

	if (!GetConsoleScreenBufferInfo(Handle, &Info))
	    return FALSE;
	Rect.Left += Info.srWindow.Left;
	Rect.Top += Info.srWindow.Top;
	Rect.Right += Info.srWindow.Right;
	Rect.Bottom += Info.srWindow.Bottom;
    }

    Params.Info.WinLeft = Rect.Left;
    Params.Info.WinTop = Rect.Top;
    Params.Info.WinRight = Rect.Right;
    Params.Info.WinBottom = Rect.Bottom;
    return ConsoleIoctl(Handle, IOCTL_CONDRV_SET_OUTPUT_INFO, &Params, sizeof(Params),
			NULL, 0, NULL);
}

WINAPI BOOL SetCurrentConsoleFontEx(HANDLE Handle, BOOL Maxwindow,
				    CONSOLE_FONT_INFOEX *Info)
{
    struct {
	CONDRV_OUTPUT_INFO_PARAMS Params;
	WCHAR FaceName[LF_FACESIZE];
    } Data;

    SIZE_T Size;

    if (Info->cbSize != sizeof(*Info)) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return FALSE;
    }

    Data.Params.Mask = SET_CONSOLE_OUTPUT_INFO_FONT;

    Data.Params.Info.FontWidth = Info->dwFontSize.X;
    Data.Params.Info.FontHeight = Info->dwFontSize.Y;
    Data.Params.Info.FontPitchFamily = Info->FontFamily;
    Data.Params.Info.FontWeight = Info->FontWeight;

    Size = wcsnlen(Info->FaceName, LF_FACESIZE - 1) * sizeof(WCHAR);
    memcpy(Data.FaceName, Info->FaceName, Size);

    Size += sizeof(CONDRV_OUTPUT_INFO_PARAMS);
    return ConsoleIoctl(Handle, IOCTL_CONDRV_SET_OUTPUT_INFO, &Data, Size, NULL, 0, NULL);
}

WINAPI BOOL ReadConsoleInputA(HANDLE Handle, INPUT_RECORD *Buffer, DWORD Length,
			      DWORD *Count)
{
    DWORD Read;

    if (!ReadConsoleInputW(Handle, Buffer, Length, &Read))
	return FALSE;
    InputRecordsWtoA(Buffer, Read);
    if (Count)
	*Count = Read;
    return TRUE;
}

WINAPI BOOL ReadConsoleInputW(HANDLE Handle, INPUT_RECORD *Buffer, DWORD Length,
			      DWORD *Count)
{
    if (!ConsoleIoctl(Handle, IOCTL_CONDRV_READ_INPUT, NULL, 0, Buffer,
		      Length * sizeof(*Buffer), Count))
	return FALSE;
    *Count /= sizeof(*Buffer);
    return TRUE;
}

WINAPI DECLSPEC_HOTPATCH BOOL WriteConsoleInputA(HANDLE Handle,
						 const INPUT_RECORD *Buffer, DWORD Count,
						 DWORD *Written)
{
    INPUT_RECORD *RecW = NULL;
    BOOL Ret;

    if (Count > 0) {
	if (!Buffer) {
	    SetLastError(ERROR_INVALID_ACCESS);
	    return FALSE;
	}
	if (!(RecW = HeapAlloc(GetProcessHeap(), 0, Count * sizeof(*RecW)))) {
	    SetLastError(ERROR_NOT_ENOUGH_MEMORY);
	    return FALSE;
	}
	memcpy(RecW, Buffer, Count * sizeof(*RecW));
	InputRecordsAtoW(RecW, Count);
    }
    Ret = WriteConsoleInputW(Handle, RecW, Count, Written);
    HeapFree(GetProcessHeap(), 0, RecW);
    return Ret;
}

WINAPI DECLSPEC_HOTPATCH BOOL WriteConsoleInputW(HANDLE Handle,
						 const INPUT_RECORD *Buffer, DWORD Count,
						 DWORD *Written)
{
    if (Count > 0 && !Buffer) {
	SetLastError(ERROR_INVALID_ACCESS);
	return FALSE;
    }

    {
	IO_STATUS_BLOCK Io;

	if (!ConsoleSetNtStatus(ConsoleRequest(Handle, IOCTL_CONDRV_WRITE_INPUT,
					       (PVOID)Buffer, Count * sizeof(*Buffer),
					       NULL, 0, &Io)))
	    return FALSE;
    }

    if (!Written) {
	SetLastError(ERROR_INVALID_ACCESS);
	return FALSE;
    }
    *Written = Count;
    return TRUE;
}

WINAPI DECLSPEC_HOTPATCH BOOL WriteConsoleOutputA(HANDLE Handle, const CHAR_INFO *Buffer,
						  COORD Size, COORD Coord,
						  SMALL_RECT *Region)
{
    INT y;
    BOOL Ret;
    COORD NewSize, NewCoord;
    CHAR_INFO *CiW;

    NewSize.X = min(Region->Right - Region->Left + 1, Size.X - Coord.X);
    NewSize.Y = min(Region->Bottom - Region->Top + 1, Size.Y - Coord.Y);

    if (NewSize.X <= 0 || NewSize.Y <= 0) {
	Region->Bottom = Region->Top + NewSize.Y - 1;
	Region->Right = Region->Left + NewSize.X - 1;
	return TRUE;
    }

    /* only copy the useful rectangle */
    if (!(CiW = HeapAlloc(GetProcessHeap(), 0,
			  sizeof(CHAR_INFO) * NewSize.X * NewSize.Y)))
	return FALSE;
    for (y = 0; y < NewSize.Y; y++)
	memcpy(&CiW[y * NewSize.X], &Buffer[(y + Coord.Y) * Size.X + Coord.X],
	       NewSize.X * sizeof(CHAR_INFO));
    CharInfoAtoW(CiW, NewSize.X * NewSize.Y);
    NewCoord.X = NewCoord.Y = 0;
    Ret = WriteConsoleOutputW(Handle, CiW, NewSize, NewCoord, Region);
    HeapFree(GetProcessHeap(), 0, CiW);
    return Ret;
}

WINAPI DECLSPEC_HOTPATCH BOOL WriteConsoleOutputW(HANDLE Handle, const CHAR_INFO *Buffer,
						  COORD Size, COORD Coord,
						  SMALL_RECT *Region)
{
    PCONDRV_OUTPUT_PARAMS Params;
    ULONG Width, Height, y;
    SIZE_T ParamsSize;
    BOOL Ret;

    if (Region->Left > Region->Right || Region->Top > Region->Bottom ||
	Size.X <= Coord.X || Size.Y <= Coord.Y) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return FALSE;
    }

    Width = min(Region->Right - Region->Left + 1, Size.X - Coord.X);
    Height = min(Region->Bottom - Region->Top + 1, Size.Y - Coord.Y);
    Region->Right = Region->Left + Width - 1;
    Region->Bottom = Region->Top + Height - 1;

    ParamsSize = sizeof(*Params) + Width * Height * sizeof(*Buffer);
    if (!(Params = HeapAlloc(GetProcessHeap(), 0, ParamsSize))) {
	SetLastError(ERROR_NOT_ENOUGH_MEMORY);
	return FALSE;
    }

    Params->Mode = CHAR_INFO_MODE_TEXTATTR;
    Params->X = Region->Left;
    Params->Y = Region->Top;
    Params->Width = Width;

    for (y = 0; y < Height; y++)
	memcpy(&((CHAR_INFO *)(Params + 1))[y * Width],
	       &Buffer[(y + Coord.Y) * Size.X + Coord.X], Width * sizeof(CHAR_INFO));

    Ret = ConsoleIoctl(Handle, IOCTL_CONDRV_WRITE_OUTPUT, Params, ParamsSize, Region,
		       sizeof(*Region), NULL);
    HeapFree(GetProcessHeap(), 0, Params);
    return Ret;
}

WINAPI DECLSPEC_HOTPATCH BOOL WriteConsoleOutputAttribute(HANDLE Handle, const WORD *Attr,
							  DWORD Length, COORD Coord,
							  DWORD *Written)
{
    PCONDRV_OUTPUT_PARAMS Params;
    SIZE_T Size;
    BOOL Ret;

    if ((Length > 0 && !Attr) || !Written) {
	SetLastError(ERROR_INVALID_ACCESS);
	return FALSE;
    }

    *Written = 0;
    Size = sizeof(*Params) + Length * sizeof(WORD);
    if (!(Params = HeapAlloc(GetProcessHeap(), 0, Size)))
	return FALSE;
    Params->Mode = CHAR_INFO_MODE_ATTR;
    Params->X = Coord.X;
    Params->Y = Coord.Y;
    Params->Width = 0;
    memcpy(Params + 1, Attr, Length * sizeof(*Attr));
    Ret = ConsoleIoctl(Handle, IOCTL_CONDRV_WRITE_OUTPUT, Params, Size, Written,
		       sizeof(*Written), NULL);
    HeapFree(GetProcessHeap(), 0, Params);
    return Ret;
}

WINAPI DECLSPEC_HOTPATCH BOOL WriteConsoleOutputCharacterA(HANDLE Handle, LPCSTR Str,
							   DWORD Length, COORD Coord,
							   DWORD *Written)
{
    BOOL Ret;
    LPWSTR StrW = NULL;
    DWORD LenW = 0;

    if (Length > 0) {
	UINT Cp = GetConsoleOutputCP();
	if (!Str) {
	    SetLastError(ERROR_INVALID_ACCESS);
	    return FALSE;
	}
	LenW = MultiByteToWideChar(Cp, 0, Str, Length, NULL, 0);

	if (!(StrW = HeapAlloc(GetProcessHeap(), 0, LenW * sizeof(WCHAR)))) {
	    SetLastError(ERROR_NOT_ENOUGH_MEMORY);
	    return FALSE;
	}
	MultiByteToWideChar(Cp, 0, Str, Length, StrW, LenW);
    }
    Ret = WriteConsoleOutputCharacterW(Handle, StrW, LenW, Coord, Written);
    HeapFree(GetProcessHeap(), 0, StrW);
    return Ret;
}

WINAPI DECLSPEC_HOTPATCH BOOL WriteConsoleOutputCharacterW(HANDLE Handle, LPCWSTR Str,
							   DWORD Length, COORD Coord,
							   DWORD *Written)
{
    PCONDRV_OUTPUT_PARAMS Params;
    SIZE_T Size;
    BOOL Ret;

    if ((Length > 0 && !Str) || !Written) {
	SetLastError(ERROR_INVALID_ACCESS);
	return FALSE;
    }

    *Written = 0;
    Size = sizeof(*Params) + Length * sizeof(WCHAR);
    if (!(Params = HeapAlloc(GetProcessHeap(), 0, Size)))
	return FALSE;
    Params->Mode = CHAR_INFO_MODE_TEXT;
    Params->X = Coord.X;
    Params->Y = Coord.Y;
    Params->Width = 0;
    memcpy(Params + 1, Str, Length * sizeof(*Str));
    Ret = ConsoleIoctl(Handle, IOCTL_CONDRV_WRITE_OUTPUT, Params, Size, Written,
		       sizeof(*Written), NULL);
    HeapFree(GetProcessHeap(), 0, Params);
    return Ret;
}

WINAPI BOOL ReadConsoleA(HANDLE Handle, PVOID Buffer, DWORD Length, DWORD *Count,
			 PCONSOLE_READCONSOLE_CONTROL Reserved)
{
    if (Length > INT_MAX) {
	SetLastError(ERROR_NOT_ENOUGH_MEMORY);
	return FALSE;
    }

    return ConsoleIoctl(Handle, IOCTL_CONDRV_READ_FILE, NULL, 0, Buffer, Length, Count);
}

WINAPI BOOL ReadConsoleW(HANDLE Handle, PVOID Buffer, DWORD Length, DWORD *Count,
			 PCONSOLE_READCONSOLE_CONTROL Reserved)
{
    BOOL Ret;

    if (Length > INT_MAX) {
	SetLastError(ERROR_NOT_ENOUGH_MEMORY);
	return FALSE;
    }

    if (Reserved) {
	CONSOLE_READCONSOLE_CONTROL *Crc = Reserved;
	PCHAR Tmp;

	if (Crc->nLength != sizeof(*Crc) || Crc->nInitialChars >= Length) {
	    SetLastError(ERROR_INVALID_PARAMETER);
	    return FALSE;
	}
	if (!(Tmp = HeapAlloc(GetProcessHeap(), 0,
			      sizeof(DWORD) + Length * sizeof(WCHAR)))) {
	    SetLastError(ERROR_NOT_ENOUGH_MEMORY);
	    return FALSE;
	}

	memcpy(Tmp, &Crc->dwCtrlWakeupMask, sizeof(DWORD));
	memcpy(Tmp + sizeof(DWORD), Buffer, Crc->nInitialChars * sizeof(WCHAR));
	Ret = ConsoleIoctl(Handle, IOCTL_CONDRV_READ_CONSOLE_CONTROL, Tmp,
			   sizeof(DWORD) + Crc->nInitialChars * sizeof(WCHAR), Tmp,
			   sizeof(DWORD) + Length * sizeof(WCHAR), Count);
	if (Ret) {
	    memcpy(&Crc->dwControlKeyState, Tmp, sizeof(DWORD));
	    *Count -= sizeof(DWORD);
	    memcpy(Buffer, Tmp + sizeof(DWORD), *Count);
	}
	HeapFree(GetProcessHeap(), 0, Tmp);
    } else {
	Ret = ConsoleIoctl(Handle, IOCTL_CONDRV_READ_CONSOLE, NULL, 0, Buffer,
			   Length * sizeof(WCHAR), Count);
    }
    if (Ret)
	*Count /= sizeof(WCHAR);
    return Ret;
}

WINAPI DECLSPEC_HOTPATCH BOOL WriteConsoleA(HANDLE Handle, PCVOID Buffer,
					    DWORD Length, DWORD *Written, PVOID Reserved)
{
    BOOL Ret;

    Ret = ConsoleIoctl(Handle, IOCTL_CONDRV_WRITE_FILE, (PVOID)Buffer, Length, NULL, 0,
		       NULL);
    if (Written)
	*Written = Ret ? Length : 0;
    return Ret;
}

WINAPI DECLSPEC_HOTPATCH BOOL WriteConsoleW(HANDLE Handle, PCVOID Buffer,
					    DWORD Length, DWORD *Written, PVOID Reserved)
{
    BOOL Ret;

    Ret = ConsoleIoctl(Handle, IOCTL_CONDRV_WRITE_CONSOLE, (PVOID)Buffer,
		       Length * sizeof(WCHAR), NULL, 0, NULL);
    if (Written)
	*Written = Ret ? Length : 0;
    return Ret;
}

WINAPI BOOL FlushConsoleInputBuffer(HANDLE Handle)
{
    return ConsoleIoctl(Handle, IOCTL_CONDRV_FLUSH, NULL, 0, NULL, 0, NULL);
}

WINAPI HRESULT CreatePseudoConsole(COORD Size, HANDLE Input, HANDLE Output, DWORD Flags,
				   HPCON *Ret)
{
    UNREFERENCED_PARAMETER(Size);
    UNREFERENCED_PARAMETER(Input);
    UNREFERENCED_PARAMETER(Output);
    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(Ret);
    return HRESULT_FROM_WIN32(ERROR_CALL_NOT_IMPLEMENTED);
}

WINAPI VOID ClosePseudoConsole(HPCON Handle)
{
    UNREFERENCED_PARAMETER(Handle);
}

WINAPI HRESULT ResizePseudoConsole(HPCON Handle, COORD Size)
{
    UNREFERENCED_PARAMETER(Handle);
    UNREFERENCED_PARAMETER(Size);
    return HRESULT_FROM_WIN32(ERROR_CALL_NOT_IMPLEMENTED);
}

VOID InitConsole(VOID)
{
    RTL_USER_PROCESS_PARAMETERS *Params = RtlGetCurrentPeb()->ProcessParameters;

    if (RtlImageNtHeader(GetModuleHandleW(NULL))->OptionalHeader.Subsystem !=
	IMAGE_SUBSYSTEM_WINDOWS_CUI) {
	if (Params->StandardInput && VerifyConsoleIoHandle(Params->StandardInput))
	    Params->StandardInput = NULL;
	if (Params->StandardOutput && VerifyConsoleIoHandle(Params->StandardOutput))
	    Params->StandardOutput = NULL;
	if (Params->StandardError && VerifyConsoleIoHandle(Params->StandardError))
	    Params->StandardError = NULL;
    }

    if (Params->ConsoleHandle == CONSOLE_HANDLE_ALLOC ||
	Params->ConsoleHandle == CONSOLE_HANDLE_ALLOC_NO_WINDOW) {
	BOOLEAN NoWindow = Params->ConsoleHandle == CONSOLE_HANDLE_ALLOC_NO_WINDOW;
	HMODULE Module = GetModuleHandleW(NULL);

	Params->ConsoleHandle = NULL;
	if (RtlImageNtHeader(Module)->OptionalHeader.Subsystem ==
	    IMAGE_SUBSYSTEM_WINDOWS_CUI)
	    AllocateConsole(NoWindow);
    } else if (Params->ConsoleHandle) {
	if (RtlImageNtHeader(GetModuleHandleW(NULL))->OptionalHeader.Subsystem !=
	    IMAGE_SUBSYSTEM_WINDOWS_CUI) {
	    NtClose(Params->ConsoleHandle);
	    Params->ConsoleHandle = NULL;
	    return;
	}
	CreateConsoleConnection(Params->ConsoleHandle);
	if (Params->ConsoleFlags & 2) {
	    InitConsoleStdHandles(FALSE);
	    Params->ConsoleFlags &= ~2;
	}
    }
}
