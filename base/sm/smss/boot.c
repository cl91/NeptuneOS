#include "smss.h"
#include <mountmgr.h>

#define BOOT_INI_MAX_SIZE (16 * 1024)
#define BOOT_INI_FILE_NAME L"\\boot.ini"
#define BOOT_INI_SECTION "NeptuneOS"
#define BOOT_INI_SYSTEM_ROOT_KEY "SystemRoot"

static PCSTR SmSkipHorizontalSpace(IN PCSTR Cursor, IN PCSTR End)
{
    while (Cursor < End && (*Cursor == ' ' || *Cursor == '\t')) {
	Cursor++;
    }
    return Cursor;
}

static PCSTR SmTrimHorizontalSpace(IN PCSTR Start, IN PCSTR End)
{
    while (End > Start && (End[-1] == ' ' || End[-1] == '\t')) {
	End--;
    }
    return End;
}

static BOOLEAN SmBufferEqualsIgnoreCase(IN PCSTR Buffer, IN ULONG Length,
					IN PCSTR Literal)
{
    ULONG LiteralLength = (ULONG)strlen(Literal);
    return Length == LiteralLength && _strnicmp(Buffer, Literal, Length) == 0;
}

static NTSTATUS SmParseBootIni(IN PCSTR Data, IN ULONG Length, OUT PWSTR SystemRoot,
			       IN ULONG SystemRootLength)
{
    PCSTR Cursor = Data;
    PCSTR End = Data + Length;
    BOOLEAN InNeptuneSection = FALSE;

    /* Accept a UTF-8 BOM, but otherwise parse the file using the ANSI code page. */
    if (Length >= 3 && (UCHAR)Cursor[0] == 0xef && (UCHAR)Cursor[1] == 0xbb &&
	(UCHAR)Cursor[2] == 0xbf) {
	Cursor += 3;
    }

    while (Cursor < End) {
	PCSTR LineStart = Cursor;
	PCSTR LineEnd;
	PCSTR Start;

	while (Cursor < End && *Cursor != '\r' && *Cursor != '\n') {
	    Cursor++;
	}
	LineEnd = Cursor;
	if (Cursor < End && *Cursor == '\r') {
	    Cursor++;
	}
	if (Cursor < End && *Cursor == '\n') {
	    Cursor++;
	}

	Start = SmSkipHorizontalSpace(LineStart, LineEnd);
	LineEnd = SmTrimHorizontalSpace(Start, LineEnd);
	if (Start == LineEnd || *Start == ';' || *Start == '#') {
	    continue;
	}

	if (*Start == '[') {
	    PCSTR SectionStart = Start + 1;
	    PCSTR SectionEnd = SectionStart;
	    while (SectionEnd < LineEnd && *SectionEnd != ']') {
		SectionEnd++;
	    }
	    if (SectionEnd == LineEnd) {
		InNeptuneSection = FALSE;
		continue;
	    }
	    SectionStart = SmSkipHorizontalSpace(SectionStart, SectionEnd);
	    SectionEnd = SmTrimHorizontalSpace(SectionStart, SectionEnd);
	    InNeptuneSection = SmBufferEqualsIgnoreCase(SectionStart,
							(ULONG)(SectionEnd - SectionStart),
							BOOT_INI_SECTION);
	    continue;
	}

	if (InNeptuneSection) {
	    PCSTR Equals = Start;
	    PCSTR KeyEnd;
	    PCSTR ValueStart;
	    PCSTR ValueEnd;
	    ANSI_STRING AnsiValue;
	    UNICODE_STRING UnicodeValue;
	    NTSTATUS Status;

	    while (Equals < LineEnd && *Equals != '=') {
		Equals++;
	    }
	    if (Equals == LineEnd) {
		continue;
	    }

	    KeyEnd = SmTrimHorizontalSpace(Start, Equals);
	    if (!SmBufferEqualsIgnoreCase(Start, (ULONG)(KeyEnd - Start),
					  BOOT_INI_SYSTEM_ROOT_KEY)) {
		continue;
	    }

	    ValueStart = SmSkipHorizontalSpace(Equals + 1, LineEnd);
	    ValueEnd = SmTrimHorizontalSpace(ValueStart, LineEnd);
	    if (ValueStart < ValueEnd && (*ValueStart == '"' || *ValueStart == '\'') &&
		ValueEnd[-1] == *ValueStart && ValueEnd - ValueStart >= 2) {
		ValueStart++;
		ValueEnd--;
	    }

	    /* A system root is an absolute NT path, such as \NeptuneOS. */
	    if (ValueEnd - ValueStart <= 1 || *ValueStart != '\\') {
		return STATUS_INVALID_PARAMETER;
	    }

	    RtlInitAnsiString(&AnsiValue, NULL);
	    AnsiValue.Buffer = (PCHAR)ValueStart;
	    AnsiValue.Length = (USHORT)(ValueEnd - ValueStart);
	    AnsiValue.MaximumLength = AnsiValue.Length;
	    RtlInitEmptyUnicodeString(&UnicodeValue, SystemRoot,
				      SystemRootLength * sizeof(WCHAR));
	    Status = RtlAnsiStringToUnicodeString(&UnicodeValue, &AnsiValue, FALSE);
	    if (!NT_SUCCESS(Status)) {
		return Status;
	    }
	    if (UnicodeValue.Length == 0 ||
		UnicodeValue.Length > (SystemRootLength - 1) * sizeof(WCHAR)) {
		return STATUS_BUFFER_TOO_SMALL;
	    }
	    SystemRoot[UnicodeValue.Length / sizeof(WCHAR)] = UNICODE_NULL;
	    return STATUS_SUCCESS;
	}
    }

    return STATUS_NOT_FOUND;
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
