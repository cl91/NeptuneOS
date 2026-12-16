#include "umtests.h"
#include <string.h>

#define BOOT_MODULES_DIRECTORY L"\\??\\BootModules"
#define BOOT_MODULE_PATH L"\\??\\BootModules\\ntdll.dll"

static BOOLEAN ExpectStatus(IN PCSTR Operation, IN NTSTATUS Status, IN NTSTATUS Expected)
{
    if (Status != Expected) {
	VgaPrint("BootModules test: %s returned 0x%x, expected 0x%x\n", Operation, Status,
		 Expected);
	return FALSE;
    }
    return TRUE;
}

static VOID InitBootModuleAttributes(OUT POBJECT_ATTRIBUTES ObjectAttributes,
				     OUT PUNICODE_STRING ObjectName, IN PCWSTR Path)
{
    RtlInitUnicodeString(ObjectName, Path);
    InitializeObjectAttributes(ObjectAttributes, ObjectName, OBJ_CASE_INSENSITIVE, NULL,
			       NULL);
}

NTSTATUS TestBootModules()
{
    BOOLEAN Success = TRUE;
    NTSTATUS Status;
    IO_STATUS_BLOCK IoStatus;
    UNICODE_STRING ObjectName;
    OBJECT_ATTRIBUTES ObjectAttributes;
    HANDLE FileHandle = NULL;
    HANDLE ReopenHandle = NULL;
    HANDLE DirectoryHandle = NULL;
    HANDLE SectionHandle = NULL;
    PVOID ViewBase = NULL;
    SIZE_T ViewSize = 0;
    LARGE_INTEGER Offset = { .QuadPart = 0 };
    UCHAR Before[4] = {};
    UCHAR After[4] = {};
    UCHAR NewData[4] = { 0xde, 0xad, 0xbe, 0xef };
    FILE_BASIC_INFORMATION BasicInfo = {};

    InitBootModuleAttributes(&ObjectAttributes, &ObjectName, BOOT_MODULE_PATH);
    Status = NtOpenFile(&FileHandle, FILE_READ_DATA | SYNCHRONIZE, &ObjectAttributes,
			&IoStatus, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
			FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
    if (!NT_SUCCESS(Status)) {
	VgaPrint("BootModules test: failed to open boot module: 0x%x\n", Status);
	return Status;
    }

    Status = NtQueryAttributesFile(&ObjectAttributes, &BasicInfo);
    Success &= ExpectStatus("NtQueryAttributesFile", Status, STATUS_SUCCESS);
    if (NT_SUCCESS(Status) && !(BasicInfo.FileAttributes & FILE_ATTRIBUTE_READONLY)) {
	VgaPrint("BootModules test: boot module is not marked read-only\n");
	Success = FALSE;
    }

    Status = NtReadFile(FileHandle, NULL, NULL, NULL, &IoStatus, Before, sizeof(Before),
			&Offset, NULL);
    Success &= ExpectStatus("initial NtReadFile", Status, STATUS_SUCCESS);

    Status = NtWriteFile(FileHandle, NULL, NULL, NULL, &IoStatus, NewData,
			 sizeof(NewData), &Offset, NULL);
    Success &= ExpectStatus("NtWriteFile", Status, STATUS_ACCESS_DENIED);

    Status = NtReadFile(FileHandle, NULL, NULL, NULL, &IoStatus, After, sizeof(After),
			&Offset, NULL);
    Success &= ExpectStatus("verification NtReadFile", Status, STATUS_SUCCESS);
    if (memcmp(Before, After, sizeof(Before)) != 0) {
	VgaPrint("BootModules test: boot module contents changed\n");
	Success = FALSE;
    }

    Status = NtOpenFile(&ReopenHandle, FILE_WRITE_DATA, &ObjectAttributes, &IoStatus,
			FILE_SHARE_READ, FILE_NON_DIRECTORY_FILE);
    Success &= ExpectStatus("write-access boot module open", Status,
			    STATUS_SHARING_VIOLATION);
    if (ReopenHandle) {
	NtClose(ReopenHandle);
	ReopenHandle = NULL;
    }

    Status = NtOpenFile(&ReopenHandle, GENERIC_WRITE, &ObjectAttributes, &IoStatus,
			FILE_SHARE_READ, FILE_NON_DIRECTORY_FILE);
    Success &= ExpectStatus("generic-write boot module open", Status,
			    STATUS_SHARING_VIOLATION);
    if (ReopenHandle) {
	NtClose(ReopenHandle);
	ReopenHandle = NULL;
    }

    Status = NtCreateFile(&ReopenHandle, FILE_READ_DATA, &ObjectAttributes, &IoStatus,
			  NULL, 0, FILE_SHARE_READ, FILE_OVERWRITE_IF,
			  FILE_NON_DIRECTORY_FILE, NULL, 0);
    Success &= ExpectStatus("overwrite boot module open", Status, STATUS_SHARING_VIOLATION);
    if (ReopenHandle) {
	NtClose(ReopenHandle);
	ReopenHandle = NULL;
    }

    Status = NtDeleteFile(&ObjectAttributes);
    Success &= ExpectStatus("NtDeleteFile", Status, STATUS_SHARING_VIOLATION);

    Status = NtCreateSection(&SectionHandle, SECTION_MAP_READ | SECTION_MAP_WRITE, NULL,
			     NULL, PAGE_READWRITE, SEC_COMMIT, FileHandle);
    Success &= ExpectStatus("writable NtCreateSection", Status, STATUS_ACCESS_DENIED);
    if (SectionHandle) {
	NtClose(SectionHandle);
	SectionHandle = NULL;
    }

    Status = NtCreateSection(&SectionHandle, SECTION_MAP_READ, NULL, NULL, PAGE_READONLY,
			     SEC_COMMIT, FileHandle);
    Success &= ExpectStatus("read-only NtCreateSection", Status, STATUS_SUCCESS);
    if (NT_SUCCESS(Status)) {
	Status = NtMapViewOfSection(SectionHandle, NtCurrentProcess(), &ViewBase, 0, 0,
				    NULL, &ViewSize, ViewShare, 0, PAGE_READWRITE);
	Success &= ExpectStatus("writable NtMapViewOfSection", Status,
				STATUS_SECTION_PROTECTION);
	if (NT_SUCCESS(Status)) {
	    NtUnmapViewOfSection(NtCurrentProcess(), ViewBase);
	}

	ViewBase = NULL;
	ViewSize = 0;
	Status = NtMapViewOfSection(SectionHandle, NtCurrentProcess(), &ViewBase, 0, 0,
				    NULL, &ViewSize, ViewShare, 0, PAGE_READONLY);
	Success &= ExpectStatus("read-only NtMapViewOfSection", Status, STATUS_SUCCESS);
	if (NT_SUCCESS(Status)) {
	    if (memcmp(ViewBase, Before, sizeof(Before)) != 0) {
		VgaPrint("BootModules test: mapped contents differ\n");
		Success = FALSE;
	    }
	    NtUnmapViewOfSection(NtCurrentProcess(), ViewBase);
	}
    }

    NtClose(FileHandle);

    InitBootModuleAttributes(&ObjectAttributes, &ObjectName, BOOT_MODULES_DIRECTORY);
    Status = NtOpenFile(&DirectoryHandle, FILE_ADD_FILE, &ObjectAttributes, &IoStatus,
			FILE_SHARE_READ, FILE_DIRECTORY_FILE);
    Success &= ExpectStatus("write-access boot modules directory open", Status,
			    STATUS_ACCESS_DENIED);
    if (DirectoryHandle) {
	NtClose(DirectoryHandle);
	DirectoryHandle = NULL;
    }

    Status = NtOpenFile(&DirectoryHandle, FILE_LIST_DIRECTORY, &ObjectAttributes,
			&IoStatus, FILE_SHARE_READ, FILE_DIRECTORY_FILE);
    Success &= ExpectStatus("read-only boot modules directory open", Status,
			    STATUS_SUCCESS);
    if (NT_SUCCESS(Status)) {
	Status = NtWriteFile(DirectoryHandle, NULL, NULL, NULL, &IoStatus, NewData,
			     sizeof(NewData), &Offset, NULL);
	Success &= ExpectStatus("NtWriteFile on boot modules directory", Status,
				STATUS_ACCESS_DENIED);
	NtClose(DirectoryHandle);
    }

    if (SectionHandle) {
	NtClose(SectionHandle);
    }

    return Success ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}
