/*
 * Minimal C runtime library that cmd needs, in order to avoid linking to any C runtime
 * library.
 */

#include "precomp.h"

#include <direct.h>
#include <string.h>
#include <wchar.h>

void *__cdecl malloc(size_t Size)
{
    if (Size == 0)
	Size = 1;

    return HeapAlloc(GetProcessHeap(), 0, Size);
}

void *__cdecl calloc(size_t Count, size_t Size)
{
    SIZE_T TotalSize;

    if (Size && Count > (SIZE_T)-1 / Size)
	return NULL;

    TotalSize = Count * Size;
    if (TotalSize == 0)
	TotalSize = 1;

    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, TotalSize);
}

void *__cdecl realloc(void *Pointer, size_t Size)
{
    if (!Pointer)
	return malloc(Size);

    if (Size == 0) {
	HeapFree(GetProcessHeap(), 0, Pointer);
	return NULL;
    }

    return HeapReAlloc(GetProcessHeap(), 0, Pointer, Size);
}

void __cdecl free(void *Pointer)
{
    if (Pointer)
	HeapFree(GetProcessHeap(), 0, Pointer);
}

wchar_t *__cdecl _wcsdup(const wchar_t *String)
{
    wchar_t *Copy = NULL;

    if (String) {
	SIZE_T Size = (wcslen(String) + 1) * sizeof(wchar_t);

	Copy = malloc(Size);
	if (Copy)
	    memcpy(Copy, String, Size);
    }

    return Copy;
}

wchar_t *__cdecl _wcsnset(wchar_t *String, wchar_t Value, size_t MaxCount)
{
    wchar_t *Ret = String;

    while ((MaxCount-- > 0) && *String)
	*String++ = Value;
    return Ret;
}

wchar_t *__cdecl wcstok(wchar_t *String, const wchar_t *Delimiters)
{
    static wchar_t *NextToken;
    wchar_t *Token;

    if (!String)
	String = NextToken;
    if (!String)
	return NULL;

    while (*String && wcschr(Delimiters, *String))
	String++;
    if (!*String) {
	NextToken = String;
	return NULL;
    }

    Token = String;
    while (*String && !wcschr(Delimiters, *String))
	String++;
    if (*String)
	*String++ = L'\0';

    NextToken = String;
    return Token;
}

int __cdecl rand(void)
{
    static BOOL Initialized;
    static ULONG Seed;

    if (!Initialized) {
	Seed = GetTickCount();
	if (!Seed)
	    Seed = 1;
	Initialized = TRUE;
    }

    return (int)(RtlRandomEx(&Seed) & RAND_MAX);
}

int __cdecl _getdrive(void)
{
    WCHAR CurrentDirectory[MAX_PATH + 1];
    DWORD Length = GetCurrentDirectoryW(ARRAYSIZE(CurrentDirectory), CurrentDirectory);

    if (!Length || Length >= ARRAYSIZE(CurrentDirectory))
	return 0;
    if (CurrentDirectory[1] != L':')
	return 0;
    if (CurrentDirectory[0] >= L'a' && CurrentDirectory[0] <= L'z')
	return CurrentDirectory[0] - L'a' + 1;
    if (CurrentDirectory[0] >= L'A' && CurrentDirectory[0] <= L'Z')
	return CurrentDirectory[0] - L'A' + 1;

    return 0;
}

static PWSTR GetCurrentDirectoryAlloc(VOID)
{
    DWORD Size = MAX_PATH + 1;
    PWSTR Buffer;

    for (;;) {
	DWORD Length;

	Buffer = malloc((SIZE_T)Size * sizeof(WCHAR));
	if (!Buffer)
	    return NULL;

	Length = GetCurrentDirectoryW(Size, Buffer);
	if (!Length) {
	    free(Buffer);
	    return NULL;
	}
	if (Length < Size)
	    return Buffer;

	free(Buffer);
	Size = Length;
    }
}

int __cdecl _wchdir(const wchar_t *Path)
{
    WCHAR DriveName[] = L"=?:";
    PWSTR CurrentDirectory;
    WCHAR Drive;

    if (!SetCurrentDirectoryW(Path))
	return -1;

    /* SetCurrentDirectoryW does not update the per-drive DOS environment. */
    CurrentDirectory = GetCurrentDirectoryAlloc();
    if (!CurrentDirectory)
	return -1;

    if (CurrentDirectory[0] == L'\\' && CurrentDirectory[1] == L'\\') {
	free(CurrentDirectory);
	return 0;
    }

    if (CurrentDirectory[1] != L':') {
	free(CurrentDirectory);
	return -1;
    }

    Drive = CurrentDirectory[0];
    if (Drive >= L'a' && Drive <= L'z')
	Drive -= L'a' - L'A';
    DriveName[1] = Drive;

    if (!SetEnvironmentVariableW(DriveName, CurrentDirectory)) {
	free(CurrentDirectory);
	return -1;
    }

    free(CurrentDirectory);
    return 0;
}

wchar_t *__cdecl _wgetdcwd(int Drive, wchar_t *Buffer, int Size)
{
    WCHAR Path[4] = L".";
    BOOL Allocated = FALSE;
    DWORD Length;

    if (Size <= 0 || Drive < 0 || Drive > 26)
	return NULL;

    if (Drive) {
	if (!(GetLogicalDrives() & (1UL << (Drive - 1))))
	    return NULL;

	Path[0] = L'A' + Drive - 1;
	Path[1] = L':';
	Path[2] = L'.';
	Path[3] = L'\0';
    }

    if (!Buffer) {
	Buffer = malloc((SIZE_T)Size * sizeof(WCHAR));
	if (!Buffer)
	    return NULL;
	Allocated = TRUE;
    }

    Length = GetFullPathNameW(Path, Size, Buffer, NULL);
    if (!Length || Length >= (DWORD)Size) {
	if (Allocated)
	    free(Buffer);
	return NULL;
    }

    return Buffer;
}

/*
 * Temporary advapi32 stubs. Remove these once advapi32 is ported.
 * Registry-backed cmd features will report that they are unavailable.
 */
LSTATUS WINAPI RegOpenKeyExW(HKEY Key, LPCWSTR SubKey, DWORD Options, REGSAM Desired,
			     PHKEY Result)
{
    UNREFERENCED_PARAMETER(Key);
    UNREFERENCED_PARAMETER(SubKey);
    UNREFERENCED_PARAMETER(Options);
    UNREFERENCED_PARAMETER(Desired);

    if (Result)
	*Result = NULL;
    return ERROR_CALL_NOT_IMPLEMENTED;
}

LSTATUS WINAPI RegQueryInfoKeyW(HKEY Key, LPWSTR Class, LPDWORD ClassLength,
				LPDWORD Reserved, LPDWORD SubKeys,
				LPDWORD MaxSubKeyLength, LPDWORD MaxClassLength,
				LPDWORD Values, LPDWORD MaxValueNameLength,
				LPDWORD MaxValueLength, LPDWORD SecurityDescriptorLength,
				PFILETIME LastWriteTime)
{
    UNREFERENCED_PARAMETER(Key);
    UNREFERENCED_PARAMETER(Class);
    UNREFERENCED_PARAMETER(ClassLength);
    UNREFERENCED_PARAMETER(Reserved);
    UNREFERENCED_PARAMETER(SubKeys);
    UNREFERENCED_PARAMETER(MaxSubKeyLength);
    UNREFERENCED_PARAMETER(MaxClassLength);
    UNREFERENCED_PARAMETER(Values);
    UNREFERENCED_PARAMETER(MaxValueNameLength);
    UNREFERENCED_PARAMETER(MaxValueLength);
    UNREFERENCED_PARAMETER(SecurityDescriptorLength);
    UNREFERENCED_PARAMETER(LastWriteTime);
    return ERROR_CALL_NOT_IMPLEMENTED;
}

LSTATUS WINAPI RegCloseKey(HKEY Key)
{
    UNREFERENCED_PARAMETER(Key);
    return ERROR_CALL_NOT_IMPLEMENTED;
}

LSTATUS WINAPI RegEnumKeyExW(HKEY Key, DWORD Index, LPWSTR Name, LPDWORD NameLength,
			     LPDWORD Reserved, LPWSTR Class, LPDWORD ClassLength,
			     PFILETIME LastWriteTime)
{
    UNREFERENCED_PARAMETER(Key);
    UNREFERENCED_PARAMETER(Index);
    UNREFERENCED_PARAMETER(Name);
    UNREFERENCED_PARAMETER(NameLength);
    UNREFERENCED_PARAMETER(Reserved);
    UNREFERENCED_PARAMETER(Class);
    UNREFERENCED_PARAMETER(ClassLength);
    UNREFERENCED_PARAMETER(LastWriteTime);
    return ERROR_CALL_NOT_IMPLEMENTED;
}

LSTATUS WINAPI RegDeleteKeyW(HKEY Key, LPCWSTR SubKey)
{
    UNREFERENCED_PARAMETER(Key);
    UNREFERENCED_PARAMETER(SubKey);
    return ERROR_CALL_NOT_IMPLEMENTED;
}

LSTATUS WINAPI RegCreateKeyExW(HKEY Key, LPCWSTR SubKey, DWORD Reserved, LPWSTR Class,
			       DWORD Options, REGSAM Desired,
			       LPSECURITY_ATTRIBUTES SecurityAttributes, PHKEY Result,
			       LPDWORD Disposition)
{
    UNREFERENCED_PARAMETER(Key);
    UNREFERENCED_PARAMETER(SubKey);
    UNREFERENCED_PARAMETER(Reserved);
    UNREFERENCED_PARAMETER(Class);
    UNREFERENCED_PARAMETER(Options);
    UNREFERENCED_PARAMETER(Desired);
    UNREFERENCED_PARAMETER(SecurityAttributes);
    UNREFERENCED_PARAMETER(Disposition);

    if (Result)
	*Result = NULL;
    return ERROR_CALL_NOT_IMPLEMENTED;
}

LSTATUS WINAPI RegSetValueExW(HKEY Key, LPCWSTR ValueName, DWORD Reserved, DWORD Type,
			      const BYTE *Data, DWORD DataSize)
{
    UNREFERENCED_PARAMETER(Key);
    UNREFERENCED_PARAMETER(ValueName);
    UNREFERENCED_PARAMETER(Reserved);
    UNREFERENCED_PARAMETER(Type);
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(DataSize);
    return ERROR_CALL_NOT_IMPLEMENTED;
}

LSTATUS WINAPI RegQueryValueExW(HKEY Key, LPCWSTR ValueName, LPDWORD Reserved,
				LPDWORD Type, LPBYTE Data, LPDWORD DataSize)
{
    UNREFERENCED_PARAMETER(Key);
    UNREFERENCED_PARAMETER(ValueName);
    UNREFERENCED_PARAMETER(Reserved);
    UNREFERENCED_PARAMETER(Type);
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(DataSize);
    return ERROR_CALL_NOT_IMPLEMENTED;
}
