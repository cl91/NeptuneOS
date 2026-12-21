#include "smss.h"
#include <ntsmns.h>

#define SYSTEM_INI_PATH L"\\SystemRoot\\config\\system.ini"
#define SUBSYSTEM_SECTION "SubSystems"
#define SESSION_MANAGER_KEY_PATH					\
    "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager"
#define SUBSYSTEM_KEY_PATH SESSION_MANAGER_KEY_PATH "\\SubSystems"
#define SUBSYSTEM_KEY_PATH_W						\
    L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\SubSystems"
#define SYSTEM_ROOT_VARIABLE_W L"%SystemRoot%"

typedef struct _SYSTEM_INI_STATE {
    HANDLE SubSystemsKey;
    BOOLEAN FoundSubSystems;
} SYSTEM_INI_STATE, *PSYSTEM_INI_STATE;

static PSTR SmDuplicateIniString(IN PCSTR Start, IN PCSTR End)
{
    ULONG Length = (ULONG)(End - Start);
    PSTR Result = SmAllocatePool(Length + 1);
    if (!Result) {
	return NULL;
    }
    memcpy(Result, Start, Length);
    Result[Length] = '\0';
    return Result;
}

static NTSTATUS SmParseIniMultiSz(IN PCSTR Start, IN PCSTR End, OUT PSTR *pResult)
{
    *pResult = NULL;
    if (!Start || !End || Start == End) {
	return STATUS_INVALID_PARAMETER;
    }

    ULONG Size = 1;
    PCSTR Cursor = Start;
    while (Cursor < End) {
	PCSTR ItemStart = Cursor;
	while (Cursor < End && *Cursor != ',') {
	    Cursor++;
	}
	PCSTR ItemEnd = SmIniTrimSpace(SmIniSkipSpace(ItemStart, Cursor), Cursor);
	if (ItemStart == ItemEnd) {
	    return STATUS_INVALID_PARAMETER;
	}
	ULONG ItemLength = (ULONG)(ItemEnd - ItemStart);
	if (Size > MAXULONG - ItemLength - 1) {
	    return STATUS_INVALID_PARAMETER;
	}
	Size += ItemLength + 1;
	if (Cursor < End) {
	    Cursor++;
	    if (Cursor == End) {
		return STATUS_INVALID_PARAMETER;
	    }
	}
    }

    PSTR Result = SmAllocatePool(Size);
    if (!Result) {
	return STATUS_NO_MEMORY;
    }
    PSTR Write = Result;
    Cursor = Start;
    while (Cursor < End) {
	PCSTR ItemStart = Cursor;
	while (Cursor < End && *Cursor != ',') {
	    Cursor++;
	}
	PCSTR ItemEnd = SmIniTrimSpace(SmIniSkipSpace(ItemStart, Cursor), Cursor);
	ULONG ItemLength = (ULONG)(ItemEnd - ItemStart);
	memcpy(Write, ItemStart, ItemLength);
	Write += ItemLength;
	*Write++ = '\0';
	if (Cursor < End) {
	    Cursor++;
	}
    }

    *pResult = Result;
    return STATUS_SUCCESS;
}

static NTSTATUS SmProcessSystemIniEntry(IN PINI_ENTRY Entry, IN PVOID Context)
{
    PSYSTEM_INI_STATE State = Context;
    if (Entry->Type == IniEntryTypeSection) {
	if (!SmIniEquals(Entry->Section, Entry->SectionLength, SUBSYSTEM_SECTION)) {
	    return STATUS_INVALID_PARAMETER;
	}
	if (!State->SubSystemsKey) {
	    RET_ERR(SmCreateRegistryKey(SESSION_MANAGER_KEY_PATH, FALSE, NULL));
	    RET_ERR(SmCreateRegistryKey(SUBSYSTEM_KEY_PATH, FALSE, &State->SubSystemsKey));
	}
	State->FoundSubSystems = TRUE;
	return STATUS_SUCCESS;
    }

    if (!State->SubSystemsKey) {
	return STATUS_INVALID_PARAMETER;
    }

    PSTR ValueName = SmDuplicateIniString(Entry->Key, Entry->Key + Entry->KeyLength);
    if (!ValueName) {
	return STATUS_NO_MEMORY;
    }

    PCSTR ValueEnd = Entry->Value + Entry->ValueLength;
    NTSTATUS Status;
    if (SmIniEquals(Entry->Key, Entry->KeyLength, "Required") ||
	SmIniEquals(Entry->Key, Entry->KeyLength, "Optional")) {
	PSTR List = NULL;
	Status = SmParseIniMultiSz(Entry->Value, ValueEnd, &List);
	if (NT_SUCCESS(Status)) {
	    Status = SmSetRegKeyValue(State->SubSystemsKey, ValueName, REG_MULTI_SZ, List,
				      0);
	}
	if (List) {
	    SmFreePool(List);
	}
    } else if (Entry->ValueLength == 0) {
	Status = STATUS_INVALID_PARAMETER;
    } else {
	PSTR Command = SmDuplicateIniString(Entry->Value, ValueEnd);
	if (!Command) {
	    Status = STATUS_NO_MEMORY;
	} else {
	    Status = SmSetRegKeyValue(State->SubSystemsKey, ValueName, REG_EXPAND_SZ,
				      Command, 0);
	    SmFreePool(Command);
	}
    }

    SmFreePool(ValueName);
    return Status;
}

NTSTATUS SmInitSystemConfig(VOID)
{
    PCSTR Data = NULL;
    ULONG Size = 0;
    RET_ERR(SmMapFile(SYSTEM_INI_PATH, &Data, &Size));

    SYSTEM_INI_STATE State = {};
    NTSTATUS Status = SmParseIni(Data, Size, SmProcessSystemIniEntry, &State);
    NtUnmapViewOfSection(NtCurrentProcess(), (PVOID)Data);
    if (State.SubSystemsKey) {
	NtClose(State.SubSystemsKey);
    }
    if (NT_SUCCESS(Status) && !State.FoundSubSystems) {
	Status = STATUS_NOT_FOUND;
    }
    return Status;
}

static NTSTATUS SmQueryRegistryValue(IN HANDLE Key, IN PCUNICODE_STRING ValueName,
				     OUT PKEY_VALUE_PARTIAL_INFORMATION *pInfo)
{
    UCHAR StackBuffer[256];
    PKEY_VALUE_PARTIAL_INFORMATION Info = (PKEY_VALUE_PARTIAL_INFORMATION)StackBuffer;
    ULONG Length = 0;
    NTSTATUS Status = NtQueryValueKey(Key, ValueName, KeyValuePartialInformation, Info,
				      sizeof(StackBuffer), &Length);
    if (Status == STATUS_BUFFER_TOO_SMALL || Status == STATUS_BUFFER_OVERFLOW) {
	if (Length < sizeof(KEY_VALUE_PARTIAL_INFORMATION)) {
	    return STATUS_INVALID_PARAMETER;
	}
	Info = SmAllocatePool(Length);
	if (!Info) {
	    return STATUS_NO_MEMORY;
	}
	Status = NtQueryValueKey(Key, ValueName, KeyValuePartialInformation, Info, Length,
				 &Length);
	if (!NT_SUCCESS(Status)) {
	    SmFreePool(Info);
	    return Status;
	}
	*pInfo = Info;
	return STATUS_SUCCESS;
    }
    if (!NT_SUCCESS(Status)) {
	return Status;
    }

    if (Info->DataLength > MAXULONG - sizeof(KEY_VALUE_PARTIAL_INFORMATION)) {
	return STATUS_INVALID_PARAMETER;
    }
    ULONG CopySize = max(Length,
			 sizeof(KEY_VALUE_PARTIAL_INFORMATION) + Info->DataLength);
    if (CopySize > sizeof(StackBuffer)) {
	return STATUS_INVALID_PARAMETER;
    }
    PKEY_VALUE_PARTIAL_INFORMATION Result = SmAllocatePool(CopySize);
    if (!Result) {
	return STATUS_NO_MEMORY;
    }
    memcpy(Result, Info, CopySize);
    *pInfo = Result;
    return STATUS_SUCCESS;
}

static NTSTATUS SmQueryRegistryString(IN HANDLE Key, IN PCUNICODE_STRING ValueName,
				      OUT PWSTR *pString)
{
    *pString = NULL;
    PKEY_VALUE_PARTIAL_INFORMATION Info = NULL;
    RET_ERR(SmQueryRegistryValue(Key, ValueName, &Info));

    NTSTATUS Status = STATUS_SUCCESS;
    if (Info->Type != REG_SZ && Info->Type != REG_EXPAND_SZ) {
	Status = STATUS_OBJECT_TYPE_MISMATCH;
	goto out;
    }
    if (Info->DataLength == 0 || Info->DataLength % sizeof(WCHAR) != 0) {
	Status = STATUS_INVALID_PARAMETER;
	goto out;
    }

    ULONG Chars = Info->DataLength / sizeof(WCHAR);
    PWSTR Data = (PWSTR)Info->Data;
    ULONG StringChars = 0;
    while (StringChars < Chars && Data[StringChars]) {
	StringChars++;
    }
    if (StringChars == Chars) {
	Status = STATUS_INVALID_PARAMETER;
	goto out;
    }

    PWSTR String = SmAllocatePool((StringChars + 1) * sizeof(WCHAR));
    if (!String) {
	Status = STATUS_NO_MEMORY;
	goto out;
    }
    RtlCopyMemory(String, Data, StringChars * sizeof(WCHAR));
    String[StringChars] = UNICODE_NULL;
    *pString = String;

out:
    SmFreePool(Info);
    return Status;
}

static NTSTATUS SmCopyRegistryMultiSz(IN PKEY_VALUE_PARTIAL_INFORMATION Info,
				      OUT PWSTR *pList, OUT PULONG pChars)
{
    *pList = NULL;
    *pChars = 0;
    if (Info->Type != REG_MULTI_SZ || Info->DataLength < 2 * sizeof(WCHAR) ||
	Info->DataLength % sizeof(WCHAR) != 0) {
	return STATUS_INVALID_PARAMETER;
    }

    ULONG Chars = Info->DataLength / sizeof(WCHAR);
    if (Chars > UNICODE_STRING_MAX_CHARS) {
	return STATUS_NAME_TOO_LONG;
    }
    PWSTR Data = (PWSTR)Info->Data;
    if (Data[Chars - 1] != UNICODE_NULL || Data[Chars - 2] != UNICODE_NULL) {
	return STATUS_INVALID_PARAMETER;
    }

    PWSTR List = SmAllocatePool(Chars * sizeof(WCHAR));
    if (!List) {
	return STATUS_NO_MEMORY;
    }
    RtlCopyMemory(List, Data, Chars * sizeof(WCHAR));
    *pList = List;
    *pChars = Chars;
    return STATUS_SUCCESS;
}

static BOOLEAN SmIsSystemRootVariable(IN PCWSTR Cursor, IN PCWSTR End)
{
    ULONG VariableChars = ARRAYSIZE(SYSTEM_ROOT_VARIABLE_W) - 1;
    return (ULONG)(End - Cursor) >= VariableChars &&
	   _wcsnicmp(Cursor, SYSTEM_ROOT_VARIABLE_W, VariableChars) == 0;
}

static NTSTATUS SmExpandSystemRoot(IN PCWSTR Source, OUT PWSTR *pResult)
{
    PCWSTR SystemRoot = SharedUserData->NtSystemRoot;
    ULONG SystemRootChars = (ULONG)wcslen(SystemRoot);
    if (SystemRootChars == 0) {
	return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    PCWSTR Cursor = Source;
    PCWSTR End = Source + wcslen(Source);
    ULONG Length = 0;
    while (Cursor < End) {
	if (SmIsSystemRootVariable(Cursor, End)) {
	    if (Length > UNICODE_STRING_MAX_CHARS - SystemRootChars) {
		return STATUS_NAME_TOO_LONG;
	    }
	    Length += SystemRootChars;
	    Cursor += ARRAYSIZE(SYSTEM_ROOT_VARIABLE_W) - 1;
	} else {
	    if (Length == UNICODE_STRING_MAX_CHARS) {
		return STATUS_NAME_TOO_LONG;
	    }
	    Length++;
	    Cursor++;
	}
    }

    PWSTR Result = SmAllocatePool((Length + 1) * sizeof(WCHAR));
    if (!Result) {
	return STATUS_NO_MEMORY;
    }
    PWSTR Write = Result;
    Cursor = Source;
    while (Cursor < End) {
	if (SmIsSystemRootVariable(Cursor, End)) {
	    RtlCopyMemory(Write, SystemRoot, SystemRootChars * sizeof(WCHAR));
	    Write += SystemRootChars;
	    Cursor += ARRAYSIZE(SYSTEM_ROOT_VARIABLE_W) - 1;
	} else {
	    *Write++ = *Cursor++;
	}
    }
    *Write = UNICODE_NULL;
    *pResult = Result;
    return STATUS_SUCCESS;
}

static NTSTATUS SmSplitCommandLine(IN PWSTR CommandLine, OUT PWSTR *pImage,
				   OUT PWSTR *pArguments)
{
    PWSTR Cursor = CommandLine;
    while (*Cursor && *Cursor <= L' ') {
	Cursor++;
    }
    if (!*Cursor) {
	return STATUS_INVALID_PARAMETER;
    }

    BOOLEAN Quoted = (*Cursor == L'"');
    if (Quoted) {
	Cursor++;
    }
    PWSTR Image = Cursor;
    if (Quoted) {
	while (*Cursor && *Cursor != L'"') {
	    Cursor++;
	}
	if (*Cursor != L'"') {
	    return STATUS_INVALID_PARAMETER;
	}
	*Cursor++ = UNICODE_NULL;
	if (*Cursor && *Cursor > L' ') {
	    return STATUS_INVALID_PARAMETER;
	}
    } else {
	while (*Cursor && *Cursor > L' ') {
	    Cursor++;
	}
	if (*Cursor) {
	    *Cursor++ = UNICODE_NULL;
	}
    }

    while (*Cursor && *Cursor <= L' ') {
	Cursor++;
    }
    *pImage = Image;
    *pArguments = Cursor;
    return STATUS_SUCCESS;
}

static NTSTATUS SmBuildSubsystemCommandLine(IN PCWSTR Arguments, IN ULONG SessionId,
					    OUT PUNICODE_STRING CommandLine)
{
    WCHAR SessionArgument[32];
    INT SessionLength = _snwprintf(SessionArgument, ARRAYSIZE(SessionArgument),
				   L"SessionId=%lu", SessionId);
    if (SessionLength < 0 || SessionLength >= ARRAYSIZE(SessionArgument)) {
	return STATUS_INVALID_PARAMETER;
    }

    ULONG ArgumentsChars = Arguments ? (ULONG)wcslen(Arguments) : 0;
    ULONG TotalChars = ArgumentsChars + (ArgumentsChars ? 1 : 0) + SessionLength;
    if (TotalChars >= UNICODE_STRING_MAX_CHARS) {
	return STATUS_NAME_TOO_LONG;
    }

    PWSTR Buffer = SmAllocatePool((TotalChars + 1) * sizeof(WCHAR));
    if (!Buffer) {
	return STATUS_NO_MEMORY;
    }
    PWSTR Write = Buffer;
    if (ArgumentsChars) {
	RtlCopyMemory(Write, Arguments, ArgumentsChars * sizeof(WCHAR));
	Write += ArgumentsChars;
	*Write++ = L' ';
    }
    RtlCopyMemory(Write, SessionArgument, SessionLength * sizeof(WCHAR));
    Write += SessionLength;
    *Write = UNICODE_NULL;

    CommandLine->Buffer = Buffer;
    CommandLine->Length = (USHORT)(TotalChars * sizeof(WCHAR));
    CommandLine->MaximumLength = (USHORT)((TotalChars + 1) * sizeof(WCHAR));
    return STATUS_SUCCESS;
}

static NTSTATUS SmCreateSubsystemEnvironment(OUT PWSTR *pEnvironment)
{
    PWSTR Environment = NULL;
    RET_ERR(RtlCreateEnvironment(FALSE, &Environment));

    UNICODE_STRING Name = RTL_CONSTANT_STRING(L"SystemRoot");
    UNICODE_STRING Value;
    RtlInitUnicodeString(&Value, SharedUserData->NtSystemRoot);
    NTSTATUS Status = RtlSetEnvironmentVariable(&Environment, &Name, &Value);
    if (!NT_SUCCESS(Status)) {
	RtlDestroyEnvironment(Environment);
	return Status;
    }

    *pEnvironment = Environment;
    return STATUS_SUCCESS;
}

static NTSTATUS SmLaunchSubsystem(IN PCUNICODE_STRING Name, IN PCWSTR CommandTemplate,
				  IN ULONG SessionId, IN PWSTR Environment,
				  OUT PHANDLE ProcessHandle)
{
    *ProcessHandle = NULL;
    SmPrint("Starting %wZ subsystem... ", Name);

    PWSTR Expanded = NULL;
    UNICODE_STRING NtImage = {};
    UNICODE_STRING CommandLine = {};
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters = NULL;
    RTL_USER_PROCESS_INFORMATION ProcessInfo = {};
    NTSTATUS Status = SmExpandSystemRoot(CommandTemplate, &Expanded);
    if (!NT_SUCCESS(Status)) {
	goto out;
    }

    PWSTR Image = NULL;
    PWSTR Arguments = NULL;
    Status = SmSplitCommandLine(Expanded, &Image, &Arguments);
    if (!NT_SUCCESS(Status)) {
	goto out;
    }
    if (!RtlDosPathNameToNtPathName_U(Image, &NtImage, NULL, NULL)) {
	Status = STATUS_OBJECT_PATH_INVALID;
	goto out;
    }

    Status = SmBuildSubsystemCommandLine(Arguments, SessionId, &CommandLine);
    if (!NT_SUCCESS(Status)) {
	goto out;
    }
    DbgTrace("Launching subsystem %wZ: %wZ\n", &NtImage, &CommandLine);
    Status = RtlCreateProcessParameters(&ProcessParameters, &NtImage, NULL, NULL,
					&CommandLine, Environment, NULL, NULL, NULL,
					NULL);
    if (!NT_SUCCESS(Status)) {
	goto out;
    }
    Status = RtlCreateUserProcess(&NtImage, OBJ_CASE_INSENSITIVE, ProcessParameters, NULL,
				  NULL, NULL, FALSE, 0, 0, &ProcessInfo);
    RtlDestroyProcessParameters(ProcessParameters);
    ProcessParameters = NULL;
    if (!NT_SUCCESS(Status)) {
	goto out;
    }

    Status = NtResumeThread(ProcessInfo.ThreadHandle, NULL);
    if (!NT_SUCCESS(Status)) {
	NtTerminateProcess(ProcessInfo.ProcessHandle, Status);
    }
    NtClose(ProcessInfo.ThreadHandle);
    if (NT_SUCCESS(Status)) {
	*ProcessHandle = ProcessInfo.ProcessHandle;
    } else {
	NtClose(ProcessInfo.ProcessHandle);
    }

out:
    if (!NT_SUCCESS(Status)) {
	SmPrint("FAIL (status 0x%x).\n", Status);
    } else {
	SmPrint("OK.\n");
    }
    if (NtImage.Buffer) {
	RtlFreeUnicodeString(&NtImage);
    }
    if (CommandLine.Buffer) {
	SmFreePool(CommandLine.Buffer);
    }
    if (Expanded) {
	SmFreePool(Expanded);
    }
    return Status;
}

static NTSTATUS SmCreateSessionObjectDirectory(IN ULONG SessionId)
{
    UNICODE_STRING SessionsName = RTL_CONSTANT_STRING(L"\\Sessions");
    OBJECT_ATTRIBUTES ObjectAttributes;
    InitializeObjectAttributes(&ObjectAttributes, &SessionsName,
			       OBJ_CASE_INSENSITIVE | OBJ_PERMANENT, NULL, NULL);

    HANDLE SessionsHandle = NULL;
    RET_ERR(NtCreateDirectoryObject(&SessionsHandle, DIRECTORY_ALL_ACCESS,
				    &ObjectAttributes));

    WCHAR SessionNameBuffer[16];
    INT SessionNameLength = _snwprintf(SessionNameBuffer, ARRAYSIZE(SessionNameBuffer),
				       L"%lu", SessionId);
    if (SessionNameLength < 0 || SessionNameLength >= ARRAYSIZE(SessionNameBuffer)) {
	NtClose(SessionsHandle);
	return STATUS_INVALID_PARAMETER;
    }

    UNICODE_STRING SessionName;
    RtlInitUnicodeString(&SessionName, SessionNameBuffer);
    InitializeObjectAttributes(&ObjectAttributes, &SessionName,
			       OBJ_CASE_INSENSITIVE | OBJ_PERMANENT, SessionsHandle,
			       NULL);
    HANDLE SessionHandle = NULL;
    NTSTATUS Status = NtCreateDirectoryObject(&SessionHandle, DIRECTORY_ALL_ACCESS,
					      &ObjectAttributes);
    if (SessionHandle) {
	NtClose(SessionHandle);
    }
    NtClose(SessionsHandle);
    return Status;
}

NTSTATUS SmLoadSubsystems(IN ULONG SessionId, OUT PHANDLE ProcessHandle)
{
    *ProcessHandle = NULL;
    RET_ERR(SmCreateSessionObjectDirectory(SessionId));

    UNICODE_STRING KeyName = RTL_CONSTANT_STRING(SUBSYSTEM_KEY_PATH_W);
    OBJECT_ATTRIBUTES ObjectAttributes;
    InitializeObjectAttributes(&ObjectAttributes, &KeyName, OBJ_CASE_INSENSITIVE, NULL,
			       NULL);

    HANDLE Key = NULL;
    RET_ERR(NtOpenKey(&Key, KEY_QUERY_VALUE, &ObjectAttributes));

    UNICODE_STRING RequiredName = RTL_CONSTANT_STRING(L"Required");
    PKEY_VALUE_PARTIAL_INFORMATION RequiredInfo = NULL;
    NTSTATUS Status = SmQueryRegistryValue(Key, &RequiredName, &RequiredInfo);
    if (!NT_SUCCESS(Status)) {
	NtClose(Key);
	return Status;
    }

    PWSTR RequiredList = NULL;
    ULONG RequiredChars = 0;
    Status = SmCopyRegistryMultiSz(RequiredInfo, &RequiredList, &RequiredChars);
    SmFreePool(RequiredInfo);
    if (!NT_SUCCESS(Status)) {
	NtClose(Key);
	return Status;
    }

    PWSTR Environment = NULL;
    Status = SmCreateSubsystemEnvironment(&Environment);
    if (!NT_SUCCESS(Status)) {
	SmFreePool(RequiredList);
	NtClose(Key);
	return Status;
    }

    PWSTR Cursor = RequiredList;
    PWSTR End = RequiredList + RequiredChars;
    while (Cursor < End && *Cursor) {
	PWSTR NameEnd = Cursor;
	while (NameEnd < End && *NameEnd) {
	    NameEnd++;
	}
	if (NameEnd == End) {
	    Status = STATUS_INVALID_PARAMETER;
	    break;
	}

	UNICODE_STRING Name = { .Buffer = Cursor,
				.Length = (USHORT)((NameEnd - Cursor) * sizeof(WCHAR)),
				.MaximumLength = (USHORT)((NameEnd - Cursor) *
							  sizeof(WCHAR)) };
	PWSTR Command = NULL;
	Status = SmQueryRegistryString(Key, &Name, &Command);
	if (!NT_SUCCESS(Status)) {
	    SmPrint("Failed to read configuration for subsystem %wZ (status 0x%x).\n",
		    &Name, Status);
	    break;
	}
	HANDLE LaunchedProcess = NULL;
	Status = SmLaunchSubsystem(&Name, Command, SessionId, Environment,
				   &LaunchedProcess);
	SmFreePool(Command);
	if (!NT_SUCCESS(Status)) {
	    break;
	}
	if (*ProcessHandle) {
	    NtClose(LaunchedProcess);
	} else {
	    *ProcessHandle = LaunchedProcess;
	}
	Cursor = NameEnd + 1;
    }

    RtlDestroyEnvironment(Environment);
    SmFreePool(RequiredList);
    NtClose(Key);
    if (!NT_SUCCESS(Status) && *ProcessHandle) {
	NtClose(*ProcessHandle);
	*ProcessHandle = NULL;
    }
    return Status;
}
