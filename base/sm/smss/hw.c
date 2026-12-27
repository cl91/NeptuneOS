#include <initguid.h>
#include "smss.h"
#include <pnpguid.h>
#define TEXT(t) L##t
#include <regstr.h>

#define SYSTEM_KEY_PATH				"\\Registry\\Machine\\System"
#define HARDWARE_KEY_PATH			"\\Registry\\Machine\\Hardware"
#define DEVICEMAP_KEY_PATH			HARDWARE_KEY_PATH "\\DeviceMap"
#define CURRENT_CONTROL_SET_KEY_PATH		SYSTEM_KEY_PATH "\\CurrentControlSet"
#define SERVICE_KEY_PATH			CURRENT_CONTROL_SET_KEY_PATH "\\Services"
#define CURRENT_CONTROL_SET_CONTROL_KEY_PATH	CURRENT_CONTROL_SET_KEY_PATH "\\Control"
#define CLASS_KEY_PATH				CURRENT_CONTROL_SET_CONTROL_KEY_PATH "\\Class"
#define ENUM_KEY_PATH				CURRENT_CONTROL_SET_KEY_PATH "\\Enum"
#define PARAMETERS_KEY_NAME			"Parameters"

#define DRIVERS_INI_PATH			L"\\??\\BootModules\\drivers.ini"
#define SYSTEM_ROOT_DRIVERS_INI_PATH		L"\\SystemRoot\\config\\drivers.ini"
#define CONFIG_INI_MAX_SIZE			(64UL * 1024)
#define SYSTEM_ROOT_PATH_PREFIX			"\\??\\"
#define SYSTEM_ROOT_VARIABLE			"%SystemRoot%"
#define SERVICE_SECTION_PREFIX			"Service."
#define CLASS_SECTION_PREFIX			"Class."
#define PARAMETER_KEY_PREFIX			"Parameter."

typedef struct _DRIVER_SERVICE {
    PSTR ServiceName;
    PSTR ImagePath;
    PSTR MatchString;		/* MULTI_SZ */
    BOOLEAN LoadIntoBusDriver;
    BOOLEAN LoadFailed;
} DRIVER_SERVICE, *PDRIVER_SERVICE;

typedef struct _CLASS_DRIVER {
    PSTR ClassName;
    PSTR ClassGuid;
    PSTR MatchString;		/* MULTI_SZ */
    PSTR LowerFilters;		/* MULTI_SZ */
    PSTR UpperFilters;		/* MULTI_SZ */
} CLASS_DRIVER, *PCLASS_DRIVER;

typedef struct _DRIVER_INI_VALUE {
    ULONG Type;
    ULONG DataSize;
    PVOID Data;
} DRIVER_INI_VALUE, *PDRIVER_INI_VALUE;

typedef enum _DRIVER_INI_SECTION {
    DriverIniSectionNone,
    DriverIniSectionService,
    DriverIniSectionClass
} DRIVER_INI_SECTION;

typedef struct _DRIVER_INI_STATE {
    DRIVER_INI_SECTION Section;
    HANDLE ServiceKey;
    HANDLE ParametersKey;
    PDRIVER_SERVICE Service;
    CLASS_DRIVER Class;
    PCSTR SystemRoot;
} DRIVER_INI_STATE, *PDRIVER_INI_STATE;

static PDRIVER_SERVICE BootDrivers;
static ULONG BootDriverCount;
static ULONG BootDriverCapacity;
static PCLASS_DRIVER ClassDrivers;
static ULONG ClassDriverCount;
static ULONG ClassDriverCapacity;

static PSTR SmDuplicateBuffer(IN PCSTR Start, IN PCSTR End)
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

static BOOLEAN SmIsSystemRootVariable(IN PCSTR Cursor, IN PCSTR End)
{
    return (ULONG)(End - Cursor) >= sizeof(SYSTEM_ROOT_VARIABLE) - 1 &&
	   _strnicmp(Cursor, SYSTEM_ROOT_VARIABLE,
		     sizeof(SYSTEM_ROOT_VARIABLE) - 1) == 0;
}

static ULONG SmExpandedStringLength(IN PCSTR Start, IN PCSTR End,
				    IN PCSTR SystemRoot)
{
    if (!SystemRoot) {
	return (ULONG)(End - Start);
    }

    ULONG Length = 0;
    ULONG SystemRootLength = (ULONG)strlen(SystemRoot);
    PCSTR Cursor = Start;
    while (Cursor < End) {
	if (SmIsSystemRootVariable(Cursor, End)) {
	    Length += SystemRootLength;
	    Cursor += sizeof(SYSTEM_ROOT_VARIABLE) - 1;
	} else {
	    Length++;
	    Cursor++;
	}
    }
    return Length;
}

static PSTR SmWriteExpandedString(IN PCSTR Start, IN PCSTR End,
				  IN PCSTR SystemRoot, OUT PSTR Destination)
{
    if (!SystemRoot) {
	ULONG Length = (ULONG)(End - Start);
	memcpy(Destination, Start, Length);
	return Destination + Length;
    }

    ULONG SystemRootLength = (ULONG)strlen(SystemRoot);
    PCSTR Cursor = Start;
    while (Cursor < End) {
	if (SmIsSystemRootVariable(Cursor, End)) {
	    memcpy(Destination, SystemRoot, SystemRootLength);
	    Destination += SystemRootLength;
	    Cursor += sizeof(SYSTEM_ROOT_VARIABLE) - 1;
	} else {
	    *Destination++ = *Cursor++;
	}
    }
    return Destination;
}

static NTSTATUS SmExpandSystemRoot(IN PCSTR Start, IN PCSTR End,
				   IN PCSTR SystemRoot, OUT PSTR *pResult)
{
    ULONG Length = SmExpandedStringLength(Start, End, SystemRoot);
    PSTR Result = SmAllocatePool(Length + 1);
    if (!Result) {
	return STATUS_NO_MEMORY;
    }
    PSTR Write = SmWriteExpandedString(Start, End, SystemRoot, Result);
    *Write = '\0';
    *pResult = Result;
    return STATUS_SUCCESS;
}

static NTSTATUS SmGetSystemRootPath(OUT PSTR *pSystemRoot)
{
    UNICODE_STRING SystemRoot;
    ANSI_STRING AnsiSystemRoot;
    ULONG PrefixLength;
    PSTR Result;
    NTSTATUS Status;

    *pSystemRoot = NULL;
    RtlInitUnicodeString(&SystemRoot, SharedUserData->NtSystemRoot);
    Status = RtlUnicodeStringToAnsiString(&AnsiSystemRoot, &SystemRoot, TRUE);
    if (!NT_SUCCESS(Status)) {
	return Status;
    }

    PrefixLength = sizeof(SYSTEM_ROOT_PATH_PREFIX) - 1;
    Result = SmAllocatePool(PrefixLength + AnsiSystemRoot.Length + 1);
    if (!Result) {
	RtlFreeAnsiString(&AnsiSystemRoot);
	return STATUS_NO_MEMORY;
    }

    RtlCopyMemory(Result, SYSTEM_ROOT_PATH_PREFIX, PrefixLength);
    RtlCopyMemory(Result + PrefixLength, AnsiSystemRoot.Buffer, AnsiSystemRoot.Length);
    Result[PrefixLength + AnsiSystemRoot.Length] = '\0';
    RtlFreeAnsiString(&AnsiSystemRoot);
    *pSystemRoot = Result;
    return STATUS_SUCCESS;
}

static PVOID SmGrowArray(IN PVOID Array, IN ULONG Count, IN OUT PULONG pCapacity,
			 IN ULONG ElementSize)
{
    ULONG Capacity = *pCapacity ? *pCapacity * 2 : 8;
    PVOID NewArray = SmAllocatePool(Capacity * ElementSize);
    if (!NewArray) {
	return NULL;
    }
    if (Array) {
	memcpy(NewArray, Array, Count * ElementSize);
	SmFreePool(Array);
    }
    *pCapacity = Capacity;
    return NewArray;
}

static NTSTATUS SmAppendBootDriver(IN PSTR ServiceName,
				   OUT PDRIVER_SERVICE *pDriver)
{
    for (ULONG i = 0; i < BootDriverCount; i++) {
	if (!_stricmp(BootDrivers[i].ServiceName, ServiceName)) {
	    return STATUS_OBJECT_NAME_COLLISION;
	}
    }
    if (BootDriverCount == BootDriverCapacity) {
	PDRIVER_SERVICE NewDrivers =
	    SmGrowArray(BootDrivers, BootDriverCount, &BootDriverCapacity,
			sizeof(*NewDrivers));
	if (!NewDrivers) {
	    return STATUS_NO_MEMORY;
	}
	BootDrivers = NewDrivers;
    }
    PDRIVER_SERVICE Driver = &BootDrivers[BootDriverCount++];
    RtlZeroMemory(Driver, sizeof(*Driver));
    Driver->ServiceName = ServiceName;
    *pDriver = Driver;
    return STATUS_SUCCESS;
}

static NTSTATUS SmAppendClassDriver(IN PCLASS_DRIVER ClassDriver)
{
    if (ClassDriverCount == ClassDriverCapacity) {
	PCLASS_DRIVER NewDrivers =
	    SmGrowArray(ClassDrivers, ClassDriverCount, &ClassDriverCapacity,
			sizeof(*NewDrivers));
	if (!NewDrivers) {
	    return STATUS_NO_MEMORY;
	}
	ClassDrivers = NewDrivers;
    }
    ClassDrivers[ClassDriverCount++] = *ClassDriver;
    return STATUS_SUCCESS;
}

static VOID SmFreeClassDriver(IN PCLASS_DRIVER ClassDriver)
{
    if (ClassDriver->ClassName) {
	SmFreePool(ClassDriver->ClassName);
    }
    if (ClassDriver->ClassGuid) {
	SmFreePool(ClassDriver->ClassGuid);
    }
    if (ClassDriver->MatchString) {
	SmFreePool(ClassDriver->MatchString);
    }
    if (ClassDriver->LowerFilters) {
	SmFreePool(ClassDriver->LowerFilters);
    }
    if (ClassDriver->UpperFilters) {
	SmFreePool(ClassDriver->UpperFilters);
    }
    RtlZeroMemory(ClassDriver, sizeof(*ClassDriver));
}

static NTSTATUS SmParseUlong(IN PCSTR Start, IN PCSTR End, OUT PULONG pValue)
{
    ULONG Base = 10;
    ULONG Value = 0;
    BOOLEAN HasDigit = FALSE;

    if (End - Start > 2 && Start[0] == '0' && (Start[1] == 'x' || Start[1] == 'X')) {
	Base = 16;
	Start += 2;
    }
    if (Start == End) {
	return STATUS_INVALID_PARAMETER;
    }
    for (PCSTR Cursor = Start; Cursor < End; Cursor++) {
	CHAR Character = *Cursor;
	ULONG Digit;
	if (Character >= '0' && Character <= '9') {
	    Digit = (ULONG)(Character - '0');
	} else if (Base == 16 && Character >= 'a' && Character <= 'f') {
	    Digit = (ULONG)(Character - 'a') + 10;
	} else if (Base == 16 && Character >= 'A' && Character <= 'F') {
	    Digit = (ULONG)(Character - 'A') + 10;
	} else {
	    return STATUS_INVALID_PARAMETER;
	}
	if (Digit >= Base || Value > (MAXULONG - Digit) / Base) {
	    return STATUS_INVALID_PARAMETER;
	}
	Value = Value * Base + Digit;
	HasDigit = TRUE;
    }
    if (!HasDigit) {
	return STATUS_INVALID_PARAMETER;
    }
    *pValue = Value;
    return STATUS_SUCCESS;
}

static NTSTATUS SmParseMultiSz(IN PCSTR Start, IN PCSTR End,
			       IN PCSTR SystemRoot, OUT PSTR *pResult,
			       OUT OPTIONAL PULONG pResultSize)
{
    *pResult = NULL;
    if (pResultSize) {
	*pResultSize = 0;
    }
    if (Start == End) {
	return STATUS_INVALID_PARAMETER;
    }

    ULONG BufferSize = 1;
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
	BufferSize += SmExpandedStringLength(ItemStart, ItemEnd, SystemRoot) + 1;
	if (Cursor < End) {
	    Cursor++;
	    if (Cursor == End) {
		return STATUS_INVALID_PARAMETER;
	    }
	}
    }

    PSTR Result = SmAllocatePool(BufferSize);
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
	Write = SmWriteExpandedString(ItemStart, ItemEnd, SystemRoot, Write);
	*Write++ = '\0';
	if (Cursor < End) {
	    Cursor++;
	}
    }
    /* The allocation is zero-initialized, so the trailing empty string is
     * already in place. */
    *pResult = Result;
    if (pResultSize) {
	*pResultSize = BufferSize;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS SmParseBoolean(IN PCSTR Start, IN PCSTR End, OUT PBOOLEAN pValue)
{
    ULONG Length = (ULONG)(End - Start);
    if (SmIniEquals(Start, Length, "1") ||
	SmIniEquals(Start, Length, "true") ||
	SmIniEquals(Start, Length, "yes")) {
	*pValue = TRUE;
	return STATUS_SUCCESS;
    }
    if (SmIniEquals(Start, Length, "0") ||
	SmIniEquals(Start, Length, "false") ||
	SmIniEquals(Start, Length, "no")) {
	*pValue = FALSE;
	return STATUS_SUCCESS;
    }
    return STATUS_INVALID_PARAMETER;
}

static NTSTATUS SmParseRegistryValue(IN PCSTR Start, IN PCSTR End,
				     IN PCSTR SystemRoot,
				     OUT PDRIVER_INI_VALUE Value)
{
    PCSTR Colon = Start;
    while (Colon < End && *Colon != ':') {
	Colon++;
    }
    if (Colon == End) {
	return STATUS_INVALID_PARAMETER;
    }
    PCSTR TypeStart = Start;
    PCSTR TypeEnd = SmIniTrimSpace(TypeStart, Colon);
    PCSTR DataStart = SmIniSkipSpace(Colon + 1, End);
    PCSTR DataEnd = SmIniTrimSpace(DataStart, End);

    if (SmIniEquals(TypeStart, (ULONG)(TypeEnd - TypeStart), "REG_DWORD")) {
	ULONG Dword = 0;
	NTSTATUS Status = SmParseUlong(DataStart, DataEnd, &Dword);
	if (!NT_SUCCESS(Status)) {
	    return Status;
	}
	PULONG Data = SmAllocatePool(sizeof(*Data));
	if (!Data) {
	    return STATUS_NO_MEMORY;
	}
	*Data = Dword;
	Value->Type = REG_DWORD;
	Value->DataSize = sizeof(*Data);
	Value->Data = Data;
	return STATUS_SUCCESS;
    }

    if (SmIniEquals(TypeStart, (ULONG)(TypeEnd - TypeStart), "REG_SZ")) {
	SmIniUnquote(&DataStart, &DataEnd);
	PSTR String = NULL;
	NTSTATUS Status = SmExpandSystemRoot(DataStart, DataEnd, SystemRoot, &String);
	if (!NT_SUCCESS(Status)) {
	    return Status;
	}
	Value->Type = REG_SZ;
	Value->DataSize = (ULONG)strlen(String) + 1;
	Value->Data = String;
	return STATUS_SUCCESS;
    }

    if (SmIniEquals(TypeStart, (ULONG)(TypeEnd - TypeStart), "REG_MULTI_SZ")) {
	SmIniUnquote(&DataStart, &DataEnd);
	PSTR MultiSz = NULL;
	ULONG MultiSzSize = 0;
	NTSTATUS Status = SmParseMultiSz(DataStart, DataEnd, SystemRoot,
					 &MultiSz, &MultiSzSize);
	if (!NT_SUCCESS(Status)) {
	    return Status;
	}
	Value->Type = REG_MULTI_SZ;
	Value->DataSize = MultiSzSize;
	Value->Data = MultiSz;
	return STATUS_SUCCESS;
    }

    return STATUS_INVALID_PARAMETER;
}

NTSTATUS SmMapFile(IN PCWSTR Path, OUT PCSTR *pData, OUT PULONG pSize)
{
    UNICODE_STRING FilePath;
    OBJECT_ATTRIBUTES ObjectAttributes;
    IO_STATUS_BLOCK IoStatus;
    FILE_STANDARD_INFORMATION FileInformation;
    HANDLE FileHandle = NULL;
    HANDLE SectionHandle = NULL;
    PVOID ViewBase = NULL;
    SIZE_T ViewSize = 0;
    NTSTATUS Status;

    RtlInitUnicodeString(&FilePath, Path);
    InitializeObjectAttributes(&ObjectAttributes, &FilePath, OBJ_CASE_INSENSITIVE,
			       NULL, NULL);
    Status = NtOpenFile(&FileHandle, GENERIC_READ | SYNCHRONIZE, &ObjectAttributes,
			&IoStatus, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
			FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
    if (!NT_SUCCESS(Status)) {
	goto out;
    }
    Status = NtQueryInformationFile(FileHandle, &IoStatus, &FileInformation,
				    sizeof(FileInformation), FileStandardInformation);
    if (!NT_SUCCESS(Status)) {
	goto out;
    }
    if (FileInformation.Directory || FileInformation.EndOfFile.QuadPart <= 0) {
	Status = STATUS_INVALID_PARAMETER;
	goto out;
    }
    if (FileInformation.EndOfFile.QuadPart > CONFIG_INI_MAX_SIZE) {
	Status = STATUS_FILE_TOO_LARGE;
	goto out;
    }

    Status = NtCreateSection(&SectionHandle, SECTION_MAP_READ, NULL, NULL,
			     PAGE_READONLY, SEC_COMMIT, FileHandle);
    if (!NT_SUCCESS(Status)) {
	goto out;
    }
    Status = NtMapViewOfSection(SectionHandle, NtCurrentProcess(), &ViewBase, 0, 0,
				NULL, &ViewSize, ViewUnmap, 0, PAGE_READONLY);
    if (!NT_SUCCESS(Status)) {
	goto out;
    }
    *pData = ViewBase;
    *pSize = (ULONG)FileInformation.EndOfFile.QuadPart;

out:
    if (SectionHandle) {
	NtClose(SectionHandle);
    }
    if (FileHandle) {
	NtClose(FileHandle);
    }
    return Status;
}

static NTSTATUS SmInitDriverService(IN PCSTR ServiceName,
				    IN OPTIONAL PCSTR SystemRoot,
				    OUT HANDLE *pServiceKey,
				    OUT HANDLE *pParametersKey)
{
    CHAR ServiceFullPath[256];
    CHAR ParametersKeyPath[256];
    CHAR ImagePath[256];
    HANDLE ServiceKey = NULL;
    HANDLE ParametersKey = NULL;
    NTSTATUS Status;

    INT Length = snprintf(ServiceFullPath, sizeof(ServiceFullPath),
			  SERVICE_KEY_PATH "\\%s", ServiceName);
    if (Length < 0 || (ULONG)Length >= sizeof(ServiceFullPath)) {
	return STATUS_NAME_TOO_LONG;
    }
    Length = snprintf(ParametersKeyPath, sizeof(ParametersKeyPath),
		      SERVICE_KEY_PATH "\\%s\\" PARAMETERS_KEY_NAME, ServiceName);
    if (Length < 0 || (ULONG)Length >= sizeof(ParametersKeyPath)) {
	return STATUS_NAME_TOO_LONG;
    }
    if (SystemRoot) {
	Length = snprintf(ImagePath, sizeof(ImagePath), "%s\\drivers\\%s.sys",
			  SystemRoot, ServiceName);
    } else {
	Length = snprintf(ImagePath, sizeof(ImagePath), "\\??\\BootModules\\%s.sys",
			  ServiceName);
    }
    if (Length < 0 || (ULONG)Length >= sizeof(ImagePath)) {
	return STATUS_NAME_TOO_LONG;
    }

    Status = SmCreateRegistryKey(ServiceFullPath, FALSE, &ServiceKey);
    if (!NT_SUCCESS(Status)) {
	return Status;
    }
    Status = SmSetRegKeyValue(ServiceKey, "ImagePath", REG_SZ, ImagePath, 0);
    if (!NT_SUCCESS(Status)) {
	NtClose(ServiceKey);
	return Status;
    }
    Status = SmCreateRegistryKey(ParametersKeyPath, FALSE, &ParametersKey);
    if (!NT_SUCCESS(Status)) {
	NtClose(ServiceKey);
	return Status;
    }
    *pServiceKey = ServiceKey;
    *pParametersKey = ParametersKey;
    return STATUS_SUCCESS;
}

static NTSTATUS SmInitClassDriver(IN PCLASS_DRIVER ClassDriver)
{
    if (!ClassDriver->ClassName || !*ClassDriver->ClassName ||
	!ClassDriver->ClassGuid || !*ClassDriver->ClassGuid) {
	return STATUS_INVALID_PARAMETER;
    }

    CHAR ClassKeyPath[256];
    INT Length = snprintf(ClassKeyPath, sizeof(ClassKeyPath), CLASS_KEY_PATH "\\%s",
			  ClassDriver->ClassGuid);
    if (Length < 0 || (ULONG)Length >= sizeof(ClassKeyPath)) {
	return STATUS_NAME_TOO_LONG;
    }

    HANDLE ClassKey = NULL;
    NTSTATUS Status = SmCreateRegistryKey(ClassKeyPath, FALSE, &ClassKey);
    if (!NT_SUCCESS(Status)) {
	return Status;
    }
    Status = SmSetRegKeyValue(ClassKey, "Class", REG_SZ,
			      (PVOID)ClassDriver->ClassName, 0);
    if (NT_SUCCESS(Status) && ClassDriver->LowerFilters) {
	Status = SmSetRegKeyValue(ClassKey, "LowerFilters", REG_MULTI_SZ,
				  (PVOID)ClassDriver->LowerFilters, 0);
    }
    if (NT_SUCCESS(Status) && ClassDriver->UpperFilters) {
	Status = SmSetRegKeyValue(ClassKey, "UpperFilters", REG_MULTI_SZ,
				  (PVOID)ClassDriver->UpperFilters, 0);
    }
    NtClose(ClassKey);
    if (!NT_SUCCESS(Status)) {
	return Status;
    }
    return SmAppendClassDriver(ClassDriver);
}

static NTSTATUS SmFinishDriverIniSection(IN OUT PDRIVER_INI_STATE State)
{
    NTSTATUS Status = STATUS_SUCCESS;
    if (State->Section == DriverIniSectionService) {
	if (State->Service->ImagePath) {
	    Status = SmSetRegKeyValue(State->ServiceKey, "ImagePath", REG_SZ,
				      State->Service->ImagePath,
				      (ULONG)strlen(State->Service->ImagePath) + 1);
	    SmFreePool(State->Service->ImagePath);
	    State->Service->ImagePath = NULL;
	}
	if (State->ServiceKey) {
	    NtClose(State->ServiceKey);
	    State->ServiceKey = NULL;
	}
	if (State->ParametersKey) {
	    NtClose(State->ParametersKey);
	    State->ParametersKey = NULL;
	}
	State->Service = NULL;
    } else if (State->Section == DriverIniSectionClass) {
	Status = SmInitClassDriver(&State->Class);
	if (NT_SUCCESS(Status)) {
	    RtlZeroMemory(&State->Class, sizeof(State->Class));
	} else {
	    SmFreeClassDriver(&State->Class);
	}
    }
    State->Section = DriverIniSectionNone;
    return Status;
}

static NTSTATUS SmProcessDriverIniEntry(IN PINI_ENTRY Entry, IN PVOID Context)
{
    PDRIVER_INI_STATE State = Context;
    if (Entry->Type == IniEntryTypeSection) {
	NTSTATUS Status = SmFinishDriverIniSection(State);
	if (!NT_SUCCESS(Status)) {
	    return Status;
	}
	if (SmIniStartsWith(Entry->Section, Entry->SectionLength,
			    SERVICE_SECTION_PREFIX)) {
	    PCSTR NameStart = Entry->Section + sizeof(SERVICE_SECTION_PREFIX) - 1;
	    PCSTR NameEnd =
		SmIniTrimSpace(NameStart, Entry->Section + Entry->SectionLength);
	    NameStart = SmIniSkipSpace(NameStart, NameEnd);
	    if (NameStart == NameEnd) {
		return STATUS_INVALID_PARAMETER;
	    }

	    PSTR ServiceName = SmDuplicateBuffer(NameStart, NameEnd);
	    if (!ServiceName) {
		return STATUS_NO_MEMORY;
	    }
	    PDRIVER_SERVICE Driver = NULL;
	    Status = SmAppendBootDriver(ServiceName, &Driver);
	    if (!NT_SUCCESS(Status)) {
		SmFreePool(ServiceName);
		return Status;
	    }
	    Status = SmInitDriverService(ServiceName, State->SystemRoot,
					 &State->ServiceKey, &State->ParametersKey);
	    if (!NT_SUCCESS(Status)) {
		return Status;
	    }
	    State->Section = DriverIniSectionService;
	    State->Service = Driver;
	} else if (SmIniStartsWith(Entry->Section, Entry->SectionLength,
				   CLASS_SECTION_PREFIX)) {
	    if (Entry->SectionLength == sizeof(CLASS_SECTION_PREFIX) - 1) {
		return STATUS_INVALID_PARAMETER;
	    }
	    State->Section = DriverIniSectionClass;
	} else {
	    return STATUS_INVALID_PARAMETER;
	}
	return STATUS_SUCCESS;
    }

    if (State->Section == DriverIniSectionNone) {
	return STATUS_INVALID_PARAMETER;
    }

    PCSTR KeyStart = Entry->Key;
    PCSTR KeyEnd = KeyStart + Entry->KeyLength;
    PCSTR ValueStart = Entry->Value;
    PCSTR ValueEnd = ValueStart + Entry->ValueLength;

    if (State->Section == DriverIniSectionService) {
	if (SmIniStartsWith(KeyStart, Entry->KeyLength, PARAMETER_KEY_PREFIX)) {
	    PCSTR NameStart = KeyStart + sizeof(PARAMETER_KEY_PREFIX) - 1;
	    PCSTR NameEnd = SmIniTrimSpace(NameStart, KeyEnd);
	    NameStart = SmIniSkipSpace(NameStart, NameEnd);
	    if (NameStart == NameEnd) {
		return STATUS_INVALID_PARAMETER;
	    }
	    PSTR ParameterName = SmDuplicateBuffer(NameStart, NameEnd);
	    if (!ParameterName) {
		return STATUS_NO_MEMORY;
	    }
	    DRIVER_INI_VALUE Value = {};
	    NTSTATUS Status = SmParseRegistryValue(ValueStart, ValueEnd,
						   State->SystemRoot, &Value);
	    if (!NT_SUCCESS(Status)) {
		SmFreePool(ParameterName);
		return Status;
	    }
	    Status = SmSetRegKeyValue(State->ParametersKey, ParameterName, Value.Type,
				      Value.Data, Value.DataSize);
	    SmFreePool(Value.Data);
	    SmFreePool(ParameterName);
	    return Status;
	} else if (SmIniEquals(KeyStart, Entry->KeyLength, "ImagePath")) {
	    if (State->Service->ImagePath) {
		return STATUS_INVALID_PARAMETER;
	    }
	    SmIniUnquote(&ValueStart, &ValueEnd);
	    return SmExpandSystemRoot(ValueStart, ValueEnd, State->SystemRoot,
				      &State->Service->ImagePath);
	} else if (SmIniEquals(KeyStart, Entry->KeyLength, "Match")) {
	    if (State->Service->MatchString) {
		return STATUS_INVALID_PARAMETER;
	    }
	    return SmParseMultiSz(ValueStart, ValueEnd, State->SystemRoot,
				  &State->Service->MatchString, NULL);
	} else if (SmIniEquals(KeyStart, Entry->KeyLength, "LoadIntoBusDriver")) {
	    return SmParseBoolean(ValueStart, ValueEnd,
				  &State->Service->LoadIntoBusDriver);
	}
	return STATUS_INVALID_PARAMETER;
    }

    if (SmIniEquals(KeyStart, Entry->KeyLength, "ClassName")) {
	if (State->Class.ClassName) {
	    return STATUS_INVALID_PARAMETER;
	}
	State->Class.ClassName = SmDuplicateBuffer(ValueStart, ValueEnd);
	if (!State->Class.ClassName) {
	    return STATUS_NO_MEMORY;
	}
    } else if (SmIniEquals(KeyStart, Entry->KeyLength, "ClassGuid")) {
	if (State->Class.ClassGuid) {
	    return STATUS_INVALID_PARAMETER;
	}
	State->Class.ClassGuid = SmDuplicateBuffer(ValueStart, ValueEnd);
	if (!State->Class.ClassGuid) {
	    return STATUS_NO_MEMORY;
	}
    } else if (SmIniEquals(KeyStart, Entry->KeyLength, "Match")) {
	if (State->Class.MatchString) {
	    return STATUS_INVALID_PARAMETER;
	}
	return SmParseMultiSz(ValueStart, ValueEnd, State->SystemRoot,
			      &State->Class.MatchString, NULL);
    } else if (SmIniEquals(KeyStart, Entry->KeyLength, "LowerFilters")) {
	if (State->Class.LowerFilters) {
	    return STATUS_INVALID_PARAMETER;
	}
	return SmParseMultiSz(ValueStart, ValueEnd, State->SystemRoot,
			      &State->Class.LowerFilters, NULL);
    } else if (SmIniEquals(KeyStart, Entry->KeyLength, "UpperFilters")) {
	if (State->Class.UpperFilters) {
	    return STATUS_INVALID_PARAMETER;
	}
	return SmParseMultiSz(ValueStart, ValueEnd, State->SystemRoot,
			      &State->Class.UpperFilters, NULL);
    } else {
	return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS SmParseDriversIni(IN PCSTR Data, IN ULONG Length,
				  IN OPTIONAL PCSTR SystemRoot)
{
    DRIVER_INI_STATE State = {
	.SystemRoot = SystemRoot
    };
    NTSTATUS Status = SmParseIni(Data, Length, SmProcessDriverIniEntry, &State);
    if (NT_SUCCESS(Status) && State.Section != DriverIniSectionNone) {
	Status = SmFinishDriverIniSection(&State);
    }
    if (State.ServiceKey) {
	NtClose(State.ServiceKey);
    }
    if (State.ParametersKey) {
	NtClose(State.ParametersKey);
    }
    if (State.Service && State.Service->ImagePath) {
	SmFreePool(State.Service->ImagePath);
	State.Service->ImagePath = NULL;
    }
    SmFreeClassDriver(&State.Class);
    return Status;
}

static NTSTATUS SmInitDriverConfigs(IN PCWSTR Path,
				    IN OPTIONAL PCSTR SystemRoot)
{
    PCSTR Data = NULL;
    ULONG Size = 0;
    RET_ERR(SmMapFile(Path, &Data, &Size));
    NTSTATUS Status = SmParseDriversIni(Data, Size, SystemRoot);
    NtUnmapViewOfSection(NtCurrentProcess(), (PVOID)Data);
    return Status;
}

NTSTATUS SmLoadDriver(IN PCSTR DriverToLoad)
{
    CHAR ServiceFullPath[512];
    snprintf(ServiceFullPath, sizeof(ServiceFullPath),
	     SERVICE_KEY_PATH "\\%s", DriverToLoad);
    SmPrint("Loading driver %s... ", ServiceFullPath);
    RET_ERR_EX(NtLoadDriverA(ServiceFullPath),
	       SmPrint("FAIL\n"));
    SmPrint("OK\n");
    return STATUS_SUCCESS;
}

static NTSTATUS SmQueryIds(IN BOOLEAN CompatibleIds,
			   IN PWCHAR DeviceId,
			   OUT PWCHAR *pBuffer,
			   OUT ULONG *pBufferSize)
{
    ULONG BufferSize = 512;
    PWCHAR Buffer = SmAllocatePool(BufferSize);
    if (!Buffer) {
	*pBufferSize = 0;
	return STATUS_NO_MEMORY;
    }
    PLUGPLAY_CONTROL_QUERY_IDS_DATA Data = {
	.Buffer = Buffer,
	.BufferSize = BufferSize
    };
    RtlInitUnicodeString(&Data.DeviceInstance, DeviceId);
    PLUGPLAY_CONTROL_CLASS Class = CompatibleIds ? PlugPlayControlQueryCompatibleIDs :
	PlugPlayControlQueryHardwareIDs;
    NTSTATUS Status = NtPlugPlayControl(Class, &Data,
					sizeof(PLUGPLAY_CONTROL_QUERY_IDS_DATA));
    if (Status == STATUS_BUFFER_TOO_SMALL) {
	SmFreePool(Buffer);
	BufferSize = Data.BufferSize;
	Buffer = SmAllocatePool(BufferSize);
	if (!Buffer) {
	    *pBufferSize = Data.BufferSize;
	    return STATUS_NO_MEMORY;
	}
	Data.Buffer = Buffer;
	Data.BufferSize = BufferSize;
	Status = NtPlugPlayControl(Class, &Data,
				   sizeof(PLUGPLAY_CONTROL_QUERY_IDS_DATA));
    }
    if (!NT_SUCCESS(Status)) {
	SmFreePool(Buffer);
	*pBuffer = NULL;
	*pBufferSize = 0;
	return Status;
    }
    *pBuffer = Buffer;
    *pBufferSize = BufferSize;
    return STATUS_SUCCESS;
}

static BOOLEAN SmWideEqualsAnsiIgnoreCase(IN PWCHAR Wide, IN PCSTR Ansi)
{
    while (*Wide != L'\0' && *Ansi != '\0') {
	WCHAR WideChar = *Wide++;
	CHAR AnsiChar = *Ansi++;
	if (WideChar >= L'A' && WideChar <= L'Z') {
	    WideChar += L'a' - L'A';
	}
	if (AnsiChar >= 'A' && AnsiChar <= 'Z') {
	    AnsiChar += 'a' - 'A';
	}
	if (WideChar != (WCHAR)(UCHAR)AnsiChar) {
	    return FALSE;
	}
    }
    return *Wide == L'\0' && *Ansi == '\0';
}

static BOOLEAN SmMatchMultiSz(IN PWCHAR Target, IN PCSTR Src)
{
    for (PCSTR Id = Src; Id && *Id != '\0'; Id += strlen(Id) + 1) {
	if (SmWideEqualsAnsiIgnoreCase(Target, Id)) {
	    return TRUE;
	}
    }
    return FALSE;
}

static LIST_ENTRY SmKnownDeviceList;

typedef struct _SM_KNOWN_DEVICE {
    UNICODE_STRING InstancePath;
    LIST_ENTRY Link;
    BOOLEAN Installed;
} SM_KNOWN_DEVICE, *PSM_KNOWN_DEVICE;

static VOID SmClearFailedDevices()
{
    LIST_ENTRY *Entry = SmKnownDeviceList.Flink;
    while (Entry != &SmKnownDeviceList) {
	LIST_ENTRY *Next = Entry->Flink;
	PSM_KNOWN_DEVICE Device =
	    CONTAINING_RECORD(Entry, SM_KNOWN_DEVICE, Link);
	if (!Device->Installed) {
	    RemoveEntryList(Entry);
	    RtlFreeUnicodeString(&Device->InstancePath);
	    SmFreePool(Device);
	}
	Entry = Next;
    }
}

static LONG SmFindDriver(IN PWCHAR InstancePath, OUT PCSTR *ClassGuid,
			 OUT PWSTR *HardwareIDs, OUT ULONG *HardwareIDsSize,
			 OUT PWSTR *CompatibleIDs, OUT ULONG *CompatibleIDsSize)
{
    *ClassGuid = NULL;
    LONG Driver = -1;
    /* First try if we can find an exact match for the device instance path. */
    for (ULONG i = 0; i < BootDriverCount; i++) {
	if (BootDrivers[i].MatchString &&
	    SmMatchMultiSz(InstancePath, BootDrivers[i].MatchString)) {
	    Driver = i;
	    break;
	}
    }
    /* Also try finding the class driver from the device instance path */
    for (ULONG i = 0; i < ClassDriverCount; i++) {
	assert(ClassDrivers[i].ClassGuid);
	if (ClassDrivers[i].MatchString &&
	    SmMatchMultiSz(InstancePath, ClassDrivers[i].MatchString)) {
	    *ClassGuid = ClassDrivers[i].ClassGuid;
	    break;
	}
    }
    if (Driver >= 0) {
	goto out;
    }

    SmQueryIds(FALSE, InstancePath, HardwareIDs, HardwareIDsSize);
    SmQueryIds(TRUE, InstancePath, CompatibleIDs, CompatibleIDsSize);
    /* Look at the hardware IDs of the device and try finding a matching driver for it. */
    if (*HardwareIDs) {
	for (PWCHAR Id = *HardwareIDs; *Id != L'\0'; Id += wcslen(Id) + 1) {
	    DPRINT("Got hardware ids %ws\n", Id);
	    if (!*ClassGuid) {
		for (ULONG i = 0; i < ClassDriverCount; i++) {
		    assert(ClassDrivers[i].ClassGuid);
		    if (ClassDrivers[i].MatchString &&
			SmMatchMultiSz(Id, ClassDrivers[i].MatchString)) {
			*ClassGuid = ClassDrivers[i].ClassGuid;
			break;
		    }
		}
	    }
	    for (ULONG i = 0; i < BootDriverCount; i++) {
		if (BootDrivers[i].MatchString &&
		    SmMatchMultiSz(Id, BootDrivers[i].MatchString)) {
		    Driver = i;
		    break;
		}
	    }
	}
	if (Driver >= 0) {
	    goto out;
	}
    }

    /* Look at the compatible IDs of the device and try finding a matching driver for it. */
    if (*CompatibleIDs) {
	for (PWCHAR Id = *CompatibleIDs; *Id != L'\0'; Id += wcslen(Id) + 1) {
	    DPRINT("Got compatible ids %ws\n", Id);
	    if (!*ClassGuid) {
		for (ULONG i = 0; i < ClassDriverCount; i++) {
		    assert(ClassDrivers[i].ClassGuid);
		    if (ClassDrivers[i].MatchString &&
			SmMatchMultiSz(Id, ClassDrivers[i].MatchString)) {
			*ClassGuid = ClassDrivers[i].ClassGuid;
			break;
		    }
		}
	    }
	    for (ULONG i = 0; i < BootDriverCount; i++) {
		if (BootDrivers[i].MatchString &&
		    SmMatchMultiSz(Id, BootDrivers[i].MatchString)) {
		    Driver = i;
		    break;
		}
	    }
	}
    }

out:
    return Driver;
}

static NTSTATUS SmInstallDevice(IN PWCHAR InstancePath)
{
    UNICODE_STRING InstancePathU = {};
    if (!RtlCreateUnicodeString(&InstancePathU, InstancePath)) {
	return STATUS_UNSUCCESSFUL;
    }
    PSM_KNOWN_DEVICE InstalledDevice = SmAllocatePool(sizeof(SM_KNOWN_DEVICE));
    if (!InstalledDevice) {
	RtlFreeUnicodeString(&InstancePathU);
	return STATUS_NO_MEMORY;
    }

    DPRINT("Trying to install device %ws\n", InstancePath);
    LoopOverList(Device, &SmKnownDeviceList, SM_KNOWN_DEVICE, Link) {
	if (!RtlCompareUnicodeString(&Device->InstancePath, &InstancePathU, TRUE)) {
	    DPRINT("Known device %wZ (%s). Skipping installation.\n",
		   &Device->InstancePath,
		   Device->Installed ? "installed" : "installation failed");
	    RtlFreeUnicodeString(&InstancePathU);
	    SmFreePool(InstalledDevice);
	    return STATUS_UNSUCCESSFUL;
	}
    }
    InstalledDevice->InstancePath = InstancePathU;
    InsertTailList(&SmKnownDeviceList, &InstalledDevice->Link);

    PCSTR ClassGuid = NULL;
    PWSTR HardwareIDs = NULL;
    ULONG HardwareIDsSize = 0;
    PWSTR CompatibleIDs = NULL;
    ULONG CompatibleIDsSize = 0;
    LONG Index = SmFindDriver(InstancePath, &ClassGuid,
			      &HardwareIDs, &HardwareIDsSize,
			      &CompatibleIDs, &CompatibleIDsSize);
    NTSTATUS Status;
    if (Index < 0) {
	DPRINT("No matching driver found for %ws\n", InstancePath);
	Status = STATUS_UNSUCCESSFUL;
	goto out;
    }
    DPRINT("Found driver %s for %ws\n", BootDrivers[Index].ServiceName, InstancePath);

    CHAR EnumKeyPath[256];
    snprintf(EnumKeyPath, sizeof(EnumKeyPath), ENUM_KEY_PATH "\\%ws",
	     InstancePath);
    /* Find the last and second to last path separators */
    LONG InstanceId = strlen(EnumKeyPath);
    assert(EnumKeyPath[InstanceId] == '\0');
    while (EnumKeyPath[--InstanceId] != '\\') {}
    if (InstanceId <= 0) {
	assert(FALSE);
	Status = STATUS_INTERNAL_ERROR;
	goto out;
    }
    EnumKeyPath[InstanceId] = '\0';
    LONG DeviceId = strlen(EnumKeyPath);
    assert(EnumKeyPath[DeviceId] == '\0');
    while (EnumKeyPath[--DeviceId] != '\\') {}
    if (DeviceId <= 0) {
	assert(FALSE);
	Status = STATUS_INTERNAL_ERROR;
	goto out;
    }
    EnumKeyPath[DeviceId] = '\0';

    RET_ERR(SmCreateRegistryKey(EnumKeyPath, FALSE, NULL));
    EnumKeyPath[DeviceId] = '\\';
    RET_ERR(SmCreateRegistryKey(EnumKeyPath, FALSE, NULL));
    EnumKeyPath[InstanceId] = '\\';
    HANDLE EnumKey = NULL;
    RET_ERR(SmCreateRegistryKey(EnumKeyPath, FALSE, &EnumKey));
    assert(EnumKey != NULL);
    RET_ERR(SmSetRegKeyValue(EnumKey, "Service", REG_SZ,
			     (PVOID)BootDrivers[Index].ServiceName, 0));
    if (ClassGuid) {
	RET_ERR(SmSetRegKeyValue(EnumKey, "ClassGUID", REG_SZ, (PVOID)ClassGuid, 0));
    }
    if (BootDrivers[Index].LoadIntoBusDriver) {
	ULONG Data = 1;
	RET_ERR(SmSetRegKeyValue(EnumKey, "LoadIntoBusDriver", REG_DWORD,
				 &Data, sizeof(ULONG)));
    }
    if (HardwareIDs) {
	assert(HardwareIDsSize);
	RET_ERR(SmSetRegKeyValueW(EnumKey, REGSTR_VAL_HARDWAREID, REG_MULTI_SZ,
				  HardwareIDs, HardwareIDsSize));
    }
    if (CompatibleIDs) {
	assert(CompatibleIDsSize);
	RET_ERR(SmSetRegKeyValueW(EnumKey, REGSTR_VAL_COMPATIBLEIDS, REG_MULTI_SZ,
				  CompatibleIDs, CompatibleIDsSize));
    }

    InstalledDevice->Installed = TRUE;
    Status = STATUS_SUCCESS;
out:
    if (HardwareIDs) {
	SmFreePool(HardwareIDs);
    }
    if (CompatibleIDs) {
	SmFreePool(CompatibleIDs);
    }

    return Status;
}

static NTSTATUS SmInitPnp(IN PCSTR Stage)
{
    SmPrint("%s Plug and Play devices...\n", Stage);

    PLUGPLAY_CONTROL_ENUMERATE_DEVICE_DATA Buffer = {};
    RtlInitUnicodeString(&Buffer.DeviceInstance, L"HTREE\\ROOT\\0");
    NTSTATUS Status = NtPlugPlayControl(PlugPlayControlEnumerateDevice, &Buffer,
					sizeof(PLUGPLAY_CONTROL_ENUMERATE_DEVICE_DATA));
    if (!NT_SUCCESS(Status) && Status != STATUS_INVALID_DEVICE_STATE) {
	goto out;
    }

    /* NtPlugPlayControl is guaranteed to finish emitting plug and play events
     * before returning, so we can simply poll the PnP event queue without waiting. */
    ULONG BufferSize = sizeof(PLUGPLAY_EVENT_BLOCK) + 512;
    PPLUGPLAY_EVENT_BLOCK Event = SmAllocatePool(BufferSize);
    if (!Event) {
	Status = STATUS_NO_MEMORY;
	goto out;
    }
    while (TRUE) {
	Status = NtGetPlugPlayEvent(TRUE, Event, BufferSize);
	if (Status == STATUS_BUFFER_TOO_SMALL) {
	    assert(Event->TotalSize > BufferSize);
	    BufferSize = Event->TotalSize;
	    SmFreePool(Event);
	    Event = SmAllocatePool(BufferSize);
	    if (!Event) {
		Status = STATUS_NO_MEMORY;
		goto out;
	    }
	    continue;
	} else if (Status == STATUS_NO_MORE_ENTRIES) {
	    Status = STATUS_SUCCESS;
	    break;
	} else if (!NT_SUCCESS(Status)) {
	    break;
	}

	/* We have a PnP event. Process the event. */
	if (Event->EventCategory == DeviceInstallEvent) {
	    if (IsEqualGUID(&Event->EventGuid, &GUID_DEVICE_ENUMERATED)) {
		Status = SmInstallDevice(Event->InstallDevice.DeviceId);
		/* If we successfully installed a driver for a device, re-enumerate it. */
		if (NT_SUCCESS(Status)) {
		    RtlInitUnicodeString(&Buffer.DeviceInstance,
					 Event->InstallDevice.DeviceId);
		    NtPlugPlayControl(PlugPlayControlEnumerateDevice, &Buffer,
				      sizeof(PLUGPLAY_CONTROL_ENUMERATE_DEVICE_DATA));
		}
	    } else {
		DPRINT("Unknown PnP event, GUID "
		       "{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}\n",
		       Event->EventGuid.Data1, Event->EventGuid.Data2,
		       Event->EventGuid.Data3, Event->EventGuid.Data4[0],
		       Event->EventGuid.Data4[1], Event->EventGuid.Data4[2],
		       Event->EventGuid.Data4[3], Event->EventGuid.Data4[4],
		       Event->EventGuid.Data4[5], Event->EventGuid.Data4[6],
		       Event->EventGuid.Data4[7]);
		assert(FALSE);
	    }
	} else {
	    DPRINT("Unknown PnP event category %d\n", Event->EventCategory);
	    assert(FALSE);
	}

	/* Dequeue the PnP event so we can get the next one. */
	PLUGPLAY_CONTROL_USER_RESPONSE_DATA ResponseData = {};
	Status = NtPlugPlayControl(PlugPlayControlUserResponse,
				   &ResponseData, sizeof(ResponseData));
	if (!NT_SUCCESS(Status)) {
	    break;
	}
    }
    SmFreePool(Event);

out:
    if (!NT_SUCCESS(Status)) {
	SmPrint("Failed to initialize the Plug and Play subsystem. Error = 0x%x\n",
		Status);
    }
    return Status;
}

NTSTATUS SmInitHardwareDatabase()
{
    InitializeListHead(&SmKnownDeviceList);
    RET_ERR(SmCreateRegistryKey(SYSTEM_KEY_PATH, TRUE, NULL));
    RET_ERR(SmCreateRegistryKey(HARDWARE_KEY_PATH, TRUE, NULL));
    RET_ERR(SmCreateRegistryKey(DEVICEMAP_KEY_PATH, TRUE, NULL));
    RET_ERR(SmCreateRegistryKey(CURRENT_CONTROL_SET_KEY_PATH, FALSE, NULL));
    RET_ERR(SmCreateRegistryKey(SERVICE_KEY_PATH, FALSE, NULL));
    RET_ERR(SmCreateRegistryKey(CURRENT_CONTROL_SET_CONTROL_KEY_PATH, FALSE, NULL));
    RET_ERR(SmCreateRegistryKey(CLASS_KEY_PATH, FALSE, NULL));
    RET_ERR(SmCreateRegistryKey(ENUM_KEY_PATH, FALSE, NULL));

    RET_ERR(SmInitDriverConfigs(DRIVERS_INI_PATH, NULL));
    RET_ERR(SmInitPnp("Enumerating boot"));
    RET_ERR(SmLoadDriver("fatfs"));
    return STATUS_SUCCESS;
}

NTSTATUS SmReinitHardware()
{
    PSTR SystemRootPath;
    NTSTATUS Status;

    RET_ERR(SmGetSystemRootPath(&SystemRootPath));
    Status = SmInitDriverConfigs(SYSTEM_ROOT_DRIVERS_INI_PATH, SystemRootPath);
    SmFreePool(SystemRootPath);
    RET_ERR(Status);
    SmClearFailedDevices();
    RET_ERR(SmInitPnp("Re-enumerating"));
    return STATUS_SUCCESS;
}
