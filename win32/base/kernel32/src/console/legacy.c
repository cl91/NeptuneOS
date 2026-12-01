/*
 * PROJECT:     LiberNT Kernel Base
 * LICENSE:     LGPL-2.1-or-later (https://spdx.org/licenses/LGPL-2.1-or-later)
 * PURPOSE:     Console entry points outside the console driver protocol
 * COPYRIGHT:   Copyright 2026 Ahmed ARIF <arif.ing@outlook.com>
 */

#include <k32.h>

static BOOL ConsoleNotImplemented(VOID)
{
    SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}

WINAPI BOOL SetConsoleCommandHistoryMode(_In_ DWORD Mode)
{
    UNREFERENCED_PARAMETER(Mode);
    return ConsoleNotImplemented();
}

static VOID ConsoleDropShellStartupFlags(VOID)
{
    PPEB Peb = NtCurrentPeb();
    IMAGE_NT_HEADERS *Headers = RtlImageNtHeader(Peb->ImageBaseAddress);

    if (!Headers || Headers->OptionalHeader.Subsystem != IMAGE_SUBSYSTEM_WINDOWS_CUI)
	return;

    Peb->ProcessParameters->Flags &= ~(STARTF_USEHOTKEY | STARTF_HASSHELLDATA);
}

WINAPI BOOLEAN ConDllInitialize(_In_ ULONG Reason, _In_opt_ PWSTR SessionDir)
{
    WCHAR Path[MAX_PATH];
    PWSTR Name;
    DWORD Length;

    UNREFERENCED_PARAMETER(SessionDir);

    if (Reason != DLL_PROCESS_ATTACH)
	return TRUE;

    ConsoleDropShellStartupFlags();

    Length = GetModuleFileNameW(NULL, Path, ARRAYSIZE(Path));
    if (Length && Length < ARRAYSIZE(Path)) {
	Name = wcsrchr(Path, L'\\');
	SetConsoleInputExeNameW(Name ? Name + 1 : Path);
    }
    InitConsole();
    return TRUE;
}

WINAPI HANDLE GetStdHandle(_In_ DWORD nStdHandle)
{
    RTL_USER_PROCESS_PARAMETERS *Parameters = NtCurrentPeb()->ProcessParameters;

    switch (nStdHandle) {
    case STD_INPUT_HANDLE:
	if (Parameters->Flags & STARTF_USEHOTKEY)
	    return NULL;
	return Parameters->StandardInput;
    case STD_OUTPUT_HANDLE:
	if (Parameters->Flags & STARTF_HASSHELLDATA)
	    return NULL;
	return Parameters->StandardOutput;
    case STD_ERROR_HANDLE:
	return Parameters->StandardError;
    }
    SetLastError(ERROR_INVALID_HANDLE);
    return INVALID_HANDLE_VALUE;
}

WINAPI BOOL SetStdHandle(_In_ DWORD nStdHandle, _In_ HANDLE hHandle)
{
    RTL_USER_PROCESS_PARAMETERS *Parameters = NtCurrentPeb()->ProcessParameters;

    switch (nStdHandle) {
    case STD_INPUT_HANDLE:
	Parameters->StandardInput = hHandle;
	return TRUE;
    case STD_OUTPUT_HANDLE:
	Parameters->StandardOutput = hHandle;
	return TRUE;
    case STD_ERROR_HANDLE:
	Parameters->StandardError = hHandle;
	return TRUE;
    }
    SetLastError(ERROR_INVALID_HANDLE);
    return FALSE;
}

WINAPI BOOL SetStdHandleEx(_In_ DWORD nStdHandle, _In_ HANDLE hHandle,
			   _Out_opt_ PHANDLE phPrevValue)
{
    RTL_USER_PROCESS_PARAMETERS *Parameters = NtCurrentPeb()->ProcessParameters;
    HANDLE *Slot;

    switch (nStdHandle) {
    case STD_INPUT_HANDLE:
	Slot = &Parameters->StandardInput;
	break;
    case STD_OUTPUT_HANDLE:
	Slot = &Parameters->StandardOutput;
	break;
    case STD_ERROR_HANDLE:
	Slot = &Parameters->StandardError;
	break;
    default:
	SetLastError(ERROR_INVALID_HANDLE);
	return FALSE;
    }
    if (phPrevValue)
	*phPrevValue = *Slot;
    *Slot = hHandle;
    return TRUE;
}

WINAPI HANDLE OpenConsoleW(_In_ LPCWSTR WsName, _In_ DWORD dwDesiredAccess,
			   _In_ BOOL bInheritHandle, _In_ DWORD dwShareMode)
{
    OBJECT_ATTRIBUTES ObjectAttributes;
    IO_STATUS_BLOCK IoStatusBlock;
    UNICODE_STRING Name;
    HANDLE Handle;
    NTSTATUS Status;
    WCHAR DevicePath[128];

    if (dwShareMode != OPEN_EXISTING) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return INVALID_HANDLE_VALUE;
    }
    if (WsName && !_wcsicmp(WsName, L"CONIN$"))
	ConsoleDevicePath(DevicePath, ARRAYSIZE(DevicePath), L"CurrentIn");
    else if (WsName && !_wcsicmp(WsName, L"CONOUT$"))
	ConsoleDevicePath(DevicePath, ARRAYSIZE(DevicePath), L"CurrentOut");
    else {
	SetLastError(ERROR_INVALID_PARAMETER);
	return INVALID_HANDLE_VALUE;
    }
    RtlInitUnicodeString(&Name, DevicePath);

    InitializeObjectAttributes(&ObjectAttributes, &Name,
			       OBJ_CASE_INSENSITIVE | (bInheritHandle ? OBJ_INHERIT : 0),
			       NULL, NULL);
    Status = NtCreateFile(&Handle, dwDesiredAccess | SYNCHRONIZE | FILE_READ_ATTRIBUTES,
			  &ObjectAttributes, &IoStatusBlock, NULL, FILE_ATTRIBUTE_NORMAL,
			  FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN,
			  FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL,
			  0);
    if (!NT_SUCCESS(Status)) {
	BaseSetLastNTError(Status);
	return INVALID_HANDLE_VALUE;
    }
    return Handle;
}

LPCWSTR
IntCheckForConsoleFileName(_In_ LPCWSTR Name, _In_ DWORD DesiredAccess)
{
    LPCWSTR ConsoleName = Name;
    ULONG DeviceNameInfo;

    DeviceNameInfo = RtlIsDosDeviceName_U(Name);
    if (DeviceNameInfo != 0) {
	ConsoleName = (LPCWSTR)((ULONG_PTR)Name + ((DeviceNameInfo >> 16) & 0xFFFF));
    }

    if (_wcsicmp(ConsoleName, CONSOLE_INPUT_FILE_NAME) == 0)
	return CONSOLE_INPUT_FILE_NAME;
    if (_wcsicmp(ConsoleName, CONSOLE_OUTPUT_FILE_NAME) == 0)
	return CONSOLE_OUTPUT_FILE_NAME;
    if (_wcsicmp(ConsoleName, CONSOLE_FILE_NAME) == 0) {
	DWORD Access = DesiredAccess & (GENERIC_READ | GENERIC_WRITE);

	if (Access == GENERIC_READ)
	    return CONSOLE_INPUT_FILE_NAME;
	if (Access == GENERIC_WRITE)
	    return CONSOLE_OUTPUT_FILE_NAME;
    }
    return NULL;
}

WINAPI BOOL VerifyConsoleIoHandle(_In_ HANDLE hIoHandle)
{
    FILE_FS_DEVICE_INFORMATION DeviceInfo;
    IO_STATUS_BLOCK IoStatusBlock;
    NTSTATUS Status;

    Status = NtQueryVolumeInformationFile(hIoHandle, &IoStatusBlock, &DeviceInfo,
					  sizeof(DeviceInfo), FileFsDeviceInformation);
    return NT_SUCCESS(Status) && DeviceInfo.DeviceType == FILE_DEVICE_CONSOLE;
}

WINAPI BOOL CloseConsoleHandle(_In_ HANDLE hHandle)
{
    return CloseHandle(hHandle);
}

WINAPI HANDLE DuplicateConsoleHandle(_In_ HANDLE hSourceHandle,
				     _In_ DWORD dwDesiredAccess,
				     _In_ BOOL bInheritHandle, _In_ DWORD dwOptions)
{
    HANDLE Handle;

    if (!DuplicateHandle(GetCurrentProcess(), hSourceHandle, GetCurrentProcess(), &Handle,
			 dwDesiredAccess, bInheritHandle, dwOptions)) {
	return INVALID_HANDLE_VALUE;
    }
    return Handle;
}

WINAPI HANDLE GetConsoleInputWaitHandle(VOID)
{
    return GetStdHandle(STD_INPUT_HANDLE);
}

WINAPI BOOL ReadConsoleInputExW(_In_ HANDLE hConsoleInput,
				_Out_writes_to_(nLength, *lpNumberOfEventsRead)
				    PINPUT_RECORD lpBuffer,
				_In_ DWORD nLength, _Out_ LPDWORD lpNumberOfEventsRead,
				_In_ WORD wFlags)
{
    DWORD Count;

    if (wFlags & ~(CONSOLE_READ_NOREMOVE | CONSOLE_READ_NOWAIT)) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return FALSE;
    }
    if (wFlags & CONSOLE_READ_NOREMOVE)
	return PeekConsoleInputW(hConsoleInput, lpBuffer, nLength, lpNumberOfEventsRead);
    if (wFlags & CONSOLE_READ_NOWAIT) {
	if (!GetNumberOfConsoleInputEvents(hConsoleInput, &Count))
	    return FALSE;
	if (!Count) {
	    *lpNumberOfEventsRead = 0;
	    return TRUE;
	}
    }
    return ReadConsoleInputW(hConsoleInput, lpBuffer, nLength, lpNumberOfEventsRead);
}

WINAPI BOOL ReadConsoleInputExA(_In_ HANDLE hConsoleInput,
				_Out_writes_to_(nLength, *lpNumberOfEventsRead)
				PINPUT_RECORD lpBuffer,
				_In_ DWORD nLength,
				_Out_ LPDWORD lpNumberOfEventsRead,
				_In_ WORD wFlags)
{
    DWORD Count;

    if (wFlags & ~(CONSOLE_READ_NOREMOVE | CONSOLE_READ_NOWAIT)) {
	SetLastError(ERROR_INVALID_PARAMETER);
	return FALSE;
    }
    if (wFlags & CONSOLE_READ_NOREMOVE)
	return PeekConsoleInputA(hConsoleInput, lpBuffer, nLength, lpNumberOfEventsRead);
    if (wFlags & CONSOLE_READ_NOWAIT) {
	if (!GetNumberOfConsoleInputEvents(hConsoleInput, &Count))
	    return FALSE;
	if (!Count) {
	    *lpNumberOfEventsRead = 0;
	    return TRUE;
	}
    }
    return ReadConsoleInputA(hConsoleInput, lpBuffer, nLength, lpNumberOfEventsRead);
}

WINAPI DWORD GetNumberOfConsoleFonts(VOID)
{
    return 1;
}

WINAPI DWORD GetConsoleFontInfo(_In_ HANDLE hConsoleOutput,
				_In_ BOOL bMaximumWindow,
				_In_ DWORD nFontCount,
				_Out_ PCONSOLE_FONT_INFO lpConsoleFontInfo)
{
    SetLastError(LOWORD(E_NOTIMPL));
    return FALSE;
}

WINAPI BOOL SetConsoleFont(_In_ HANDLE hConsoleOutput, _In_ DWORD nFont)
{
    SetLastError(LOWORD(E_NOTIMPL));
    return FALSE;
}

WINAPI BOOL SetConsoleIcon(_In_ HICON hIcon)
{
    return ConsoleNotImplemented();
}

WINAPI BOOL SetConsoleKeyShortcuts(_In_ BOOL bSet, _In_ BYTE bReserveKeys,
				   _In_ LPAPPKEY lpAppKeys, _In_ DWORD dwNumAppKeys)
{
    return ConsoleNotImplemented();
}

WINAPI BOOL GetConsoleKeyboardLayoutNameA(_Out_ LPSTR pszLayout)
{
    return ConsoleNotImplemented();
}

WINAPI BOOL GetConsoleKeyboardLayoutNameW(_Out_ LPWSTR pszLayout)
{
    return ConsoleNotImplemented();
}

WINAPI HMENU ConsoleMenuControl(_In_ HANDLE hConsoleOutput, _In_ DWORD dwCmdIdLow,
				_In_ DWORD dwCmdIdHigh)
{
    ConsoleNotImplemented();
    return NULL;
}

WINAPI BOOL SetConsoleMenuClose(_In_ BOOL bEnable)
{
    return ConsoleNotImplemented();
}

WINAPI BOOL SetConsoleCursor(_In_ HANDLE hConsoleOutput, _In_ HCURSOR hCursor)
{
    return ConsoleNotImplemented();
}

WINAPI INT ShowConsoleCursor(_In_ HANDLE hConsoleOutput, _In_ BOOL bShow)
{
    ConsoleNotImplemented();
    return -1;
}

WINAPI BOOL SetConsoleMaximumWindowSize(_In_ HANDLE hConsoleOutput,
					_In_ COORD dwMaximumSize)
{
    return ConsoleNotImplemented();
}

WINAPI DWORD SetLastConsoleEventActive(VOID)
{
    return ConsoleNotImplemented();
}

WINAPI BOOL GetConsoleSelectionInfo(_Out_ PCONSOLE_SELECTION_INFO lpConsoleSelectionInfo)
{
    return ConsoleNotImplemented();
}

WINAPI BOOL GetConsoleHistoryInfo(_Out_ PCONSOLE_HISTORY_INFO lpConsoleHistoryInfo)
{
    return ConsoleNotImplemented();
}

WINAPI BOOL SetConsoleHistoryInfo(_In_ PCONSOLE_HISTORY_INFO lpConsoleHistoryInfo)
{
    return ConsoleNotImplemented();
}

WINAPI BOOL GetConsoleHardwareState(_In_ HANDLE hConsoleOutput, _Out_ PDWORD Flags,
				    _Out_ PDWORD State)
{
    return ConsoleNotImplemented();
}

WINAPI BOOL SetConsoleHardwareState(_In_ HANDLE hConsoleOutput, _In_ DWORD Flags,
				    _In_ DWORD State)
{
    return ConsoleNotImplemented();
}

WINAPI BOOL InvalidateConsoleDIBits(_In_ HANDLE hConsoleOutput, _In_ PSMALL_RECT lpRect)
{
    return ConsoleNotImplemented();
}

WINAPI BOOL SetConsolePalette(_In_ HANDLE hConsoleOutput, _In_ HPALETTE hPalette,
			      _In_ UINT dwUsage)
{
    return ConsoleNotImplemented();
}

WINAPI BOOL WriteConsoleInputVDMA(_In_ HANDLE hConsoleInput,
				  _In_reads_(nLength) CONST INPUT_RECORD *lpBuffer,
				  _In_ DWORD nLength,
				  _Out_ LPDWORD lpNumberOfEventsWritten)
{
    return ConsoleNotImplemented();
}

WINAPI BOOL WriteConsoleInputVDMW(_In_ HANDLE hConsoleInput,
				  _In_reads_(nLength) CONST INPUT_RECORD *lpBuffer,
				  _In_ DWORD nLength,
				  _Out_ LPDWORD lpNumberOfEventsWritten)
{
    return ConsoleNotImplemented();
}

WINAPI BOOL GetConsoleNlsMode(_In_ HANDLE hConsole, _Out_ PDWORD lpdwNlsMode)
{
    return ConsoleNotImplemented();
}

WINAPI BOOL SetConsoleNlsMode(_In_ HANDLE hConsole, _In_ DWORD FdwNlsMode)
{
    UNREFERENCED_PARAMETER(FdwNlsMode);
    return ConsoleNotImplemented();
}

WINAPI BOOL GetConsoleCharType(_In_ HANDLE hConsole, _In_ COORD CoordCheck,
			       _Out_ PDWORD pdwType)
{
    UNREFERENCED_PARAMETER(CoordCheck);
    return ConsoleNotImplemented();
}

WINAPI BOOL SetConsoleLocalEUDC(_In_ HANDLE hConsoleHandle, _In_ WORD wCodePoint,
				_In_ COORD cFontSize, _In_ PCHAR lpSB)
{
    return ConsoleNotImplemented();
}

WINAPI BOOL SetConsoleCursorMode(_In_ HANDLE hConsoleHandle, _In_ BOOL Blink,
				 _In_ BOOL DBEnable)
{
    return ConsoleNotImplemented();
}

WINAPI BOOL GetConsoleCursorMode(_In_ HANDLE hConsoleHandle, _Out_ PBOOL pbBlink,
				 _Out_ PBOOL pbDBEnable)
{
    return ConsoleNotImplemented();
}

WINAPI BOOL RegisterConsoleOS2(_In_ BOOL fOs2Register)
{
    return ConsoleNotImplemented();
}

WINAPI BOOL SetConsoleOS2OemFormat(_In_ BOOL fOs2OemFormat)
{
    return ConsoleNotImplemented();
}

WINAPI BOOL RegisterConsoleIME(_In_ HWND hWndConsoleIME,
			       _Out_opt_ DWORD *lpdwConsoleThreadId)
{
    return ConsoleNotImplemented();
}

WINAPI BOOL UnregisterConsoleIME(VOID)
{
    return ConsoleNotImplemented();
}
