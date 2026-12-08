#include "smss.h"
#include <mountmgr.h>

#define BOOT_INI_MAX_SIZE (16 * 1024)
#define BOOT_INI_FILE_NAME L"\\boot.ini"
#define BOOT_INI_SECTION "NeptuneOS"
#define BOOT_INI_SYSTEM_ROOT_KEY "SystemRoot"

typedef struct _BOOT_INI_CONTEXT {
    PWSTR SystemRoot;
    ULONG SystemRootLength;
    BOOLEAN Found;
} BOOT_INI_CONTEXT, *PBOOT_INI_CONTEXT;

static NTSTATUS SmParseBootIniEntry(IN PINI_ENTRY Entry, IN PVOID Context)
{
    PBOOT_INI_CONTEXT BootIni = Context;
    if (Entry->Type == IniEntryTypeSection || BootIni->Found ||
	!Entry->Section ||
	!SmIniEquals(Entry->Section, Entry->SectionLength, BOOT_INI_SECTION) ||
	!SmIniEquals(Entry->Key, Entry->KeyLength, BOOT_INI_SYSTEM_ROOT_KEY)) {
	return STATUS_SUCCESS;
    }

    PCSTR ValueStart = Entry->Value;
    PCSTR ValueEnd = Entry->Value + Entry->ValueLength;
    /* A system root is an absolute NT path, such as \NeptuneOS. */
    if (ValueEnd - ValueStart <= 1 || *ValueStart != '\\') {
	return STATUS_INVALID_PARAMETER;
    }

    ANSI_STRING AnsiValue;
    UNICODE_STRING UnicodeValue;
    RtlInitAnsiString(&AnsiValue, NULL);
    AnsiValue.Buffer = (PCHAR)ValueStart;
    AnsiValue.Length = (USHORT)(ValueEnd - ValueStart);
    AnsiValue.MaximumLength = AnsiValue.Length;
    RtlInitEmptyUnicodeString(&UnicodeValue, BootIni->SystemRoot,
			      BootIni->SystemRootLength * sizeof(WCHAR));
    NTSTATUS Status = RtlAnsiStringToUnicodeString(&UnicodeValue, &AnsiValue, FALSE);
    if (!NT_SUCCESS(Status)) {
	return Status;
    }
    if (UnicodeValue.Length == 0 ||
	UnicodeValue.Length > (BootIni->SystemRootLength - 1) * sizeof(WCHAR)) {
	return STATUS_BUFFER_TOO_SMALL;
    }
    BootIni->SystemRoot[UnicodeValue.Length / sizeof(WCHAR)] = UNICODE_NULL;
    BootIni->Found = TRUE;
    return STATUS_SUCCESS;
}

static NTSTATUS SmParseBootIni(IN PCSTR Data, IN ULONG Length, OUT PWSTR SystemRoot,
			       IN ULONG SystemRootLength)
{
    BOOT_INI_CONTEXT Context = {
	.SystemRoot = SystemRoot,
	.SystemRootLength = SystemRootLength
    };
    NTSTATUS Status = SmParseIni(Data, Length, SmParseBootIniEntry, &Context);
    if (!NT_SUCCESS(Status)) {
	return Status;
    }
    return Context.Found ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

static NTSTATUS SmReadBootIni(IN PUNICODE_STRING BootIniPath, OUT PWSTR SystemRoot,
			      IN ULONG SystemRootLength)
{
    OBJECT_ATTRIBUTES ObjectAttributes;
    IO_STATUS_BLOCK IoStatus;
    FILE_STANDARD_INFORMATION FileInformation;
    HANDLE FileHandle = NULL;
    PCHAR Data = NULL;
    NTSTATUS Status;

    InitializeObjectAttributes(&ObjectAttributes, BootIniPath, OBJ_CASE_INSENSITIVE, NULL,
			       NULL);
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
    if (FileInformation.EndOfFile.QuadPart > BOOT_INI_MAX_SIZE) {
	Status = STATUS_FILE_TOO_LARGE;
	goto out;
    }

    Data = SmAllocatePool((ULONG)FileInformation.EndOfFile.QuadPart + 1);
    if (!Data) {
	Status = STATUS_NO_MEMORY;
	goto out;
    }

    Status = NtReadFile(FileHandle, NULL, NULL, NULL, &IoStatus, Data,
			(ULONG)FileInformation.EndOfFile.QuadPart, NULL, NULL);
    if (!NT_SUCCESS(Status)) {
	goto out;
    }
    if (IoStatus.Information != (ULONG_PTR)FileInformation.EndOfFile.QuadPart) {
	Status = STATUS_END_OF_FILE;
	goto out;
    }
    Data[FileInformation.EndOfFile.QuadPart] = '\0';

    Status = SmParseBootIni(Data, (ULONG)FileInformation.EndOfFile.QuadPart, SystemRoot,
			    SystemRootLength);

out:
    if (Data) {
	SmFreePool(Data);
    }
    if (FileHandle) {
	NtClose(FileHandle);
    }
    return Status;
}

NTSTATUS SmSearchSystemRoot(IN PMOUNTMGR_MOUNT_POINTS MountPoints, OUT PCHAR BootDrive,
			    OUT PUNICODE_STRING MountTarget, OUT PWSTR SystemRoot,
			    IN ULONG SystemRootLength)
{
    WCHAR BootIniPath[64];
    WCHAR ParsedSystemRoot[SM_SYSTEM_ROOT_MAX_LENGTH];

    if (!MountPoints || !BootDrive || !MountTarget || !SystemRoot) {
	return STATUS_INVALID_PARAMETER;
    }
    if (SystemRootLength < 2) {
	return STATUS_BUFFER_TOO_SMALL;
    }

    *BootDrive = UNICODE_NULL;
    RtlInitUnicodeString(MountTarget, NULL);
    SystemRoot[0] = UNICODE_NULL;

    for (ULONG i = 0; i < MountPoints->NumberOfMountPoints; i++) {
	PMOUNTMGR_MOUNT_POINT MountPoint = &MountPoints->MountPoints[i];
	UNICODE_STRING SymbolicLink = {
	    .Buffer = (PWSTR)((PCHAR)MountPoints + MountPoint->SymbolicLinkNameOffset),
	    .Length = MountPoint->SymbolicLinkNameLength,
	    .MaximumLength = MountPoint->SymbolicLinkNameLength
	};
	UNICODE_STRING BootIniPathString;
	ULONG PathLength;
	NTSTATUS Status;

	if (!MOUNTMGR_IS_DRIVE_LETTER(&SymbolicLink) || !MountPoint->DeviceNameLength) {
	    continue;
	}

	PathLength = SymbolicLink.Length / sizeof(WCHAR);
	if (PathLength + (ARRAYSIZE(BOOT_INI_FILE_NAME) - 1) >= ARRAYSIZE(BootIniPath)) {
	    continue;
	}
	RtlCopyMemory(BootIniPath, SymbolicLink.Buffer, SymbolicLink.Length);
	RtlCopyMemory(&BootIniPath[PathLength], BOOT_INI_FILE_NAME,
		      sizeof(BOOT_INI_FILE_NAME) - sizeof(WCHAR));
	PathLength += ARRAYSIZE(BOOT_INI_FILE_NAME) - 1;
	BootIniPath[PathLength] = UNICODE_NULL;
	RtlInitUnicodeString(&BootIniPathString, BootIniPath);

	Status = SmReadBootIni(&BootIniPathString, ParsedSystemRoot,
			       ARRAYSIZE(ParsedSystemRoot));
	if (!NT_SUCCESS(Status)) {
	    continue;
	}

	if (wcslen(ParsedSystemRoot) + 1 > SystemRootLength) {
	    return STATUS_BUFFER_TOO_SMALL;
	}
	*BootDrive = SymbolicLink.Buffer[12];
	MountTarget->Buffer = (PWSTR)((PCHAR)MountPoints + MountPoint->DeviceNameOffset);
	MountTarget->Length = MountPoint->DeviceNameLength;
	MountTarget->MaximumLength = MountPoint->DeviceNameLength;
	RtlCopyMemory(SystemRoot, ParsedSystemRoot,
		      (wcslen(ParsedSystemRoot) + 1) * sizeof(WCHAR));
	return STATUS_SUCCESS;
    }

    return STATUS_NOT_FOUND;
}
