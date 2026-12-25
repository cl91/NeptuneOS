#include "smss.h"
#include <mountmgr.h>

PCSTR SMSS_BANNER = "\nNeptune OS Session Manager [Version " VER_PRODUCTVERSION_STRING "]\n";

NTSTATUS SmPrint(PCSTR Format, ...)
{
    char buf[512];
    va_list arglist;
    va_start(arglist, Format);
    int n = _vsnprintf(buf, sizeof(buf), Format, arglist);
    va_end(arglist);
    if (n <= 0) {
	return STATUS_UNSUCCESSFUL;
    }
    NtDisplayStringA(buf);
    return STATUS_SUCCESS;
}

static NTSTATUS SmOpenKeyboard(IN PCWSTR ClassDeviceName,
			       OUT PHANDLE Keyboard,
			       OUT PHANDLE Event)
{
    UNICODE_STRING ClassDevice;
    OBJECT_ATTRIBUTES ObjectAttributes;
    IO_STATUS_BLOCK Iosb;
    NTSTATUS Status;

    RtlInitUnicodeString(&ClassDevice, ClassDeviceName);
    InitializeObjectAttributes(&ObjectAttributes,
			       &ClassDevice, OBJ_CASE_INSENSITIVE, NULL, NULL);

    //
    // Open a handle to the keyboard class device
    //
    Status = NtCreateFile(Keyboard,
			  SYNCHRONIZE | GENERIC_READ | FILE_READ_ATTRIBUTES,
			  &ObjectAttributes, &Iosb,
			  NULL, FILE_ATTRIBUTE_NORMAL, 0, FILE_OPEN,
			  FILE_DIRECTORY_FILE, NULL, 0);
    if (!NT_SUCCESS(Status)) {
	return Status;
    }

    //
    // Now create an event that will be used to wait on the device
    //
    InitializeObjectAttributes(&ObjectAttributes, NULL, 0, NULL, NULL);
    Status = NtCreateEvent(Event, EVENT_ALL_ACCESS, &ObjectAttributes, 1, 0);

    if (!NT_SUCCESS(Status)) {
	return Status;
    }

    return STATUS_SUCCESS;
}

static NTSTATUS SmWaitForInput(IN HANDLE Keyboard,
			       IN HANDLE Event,
			       IN PVOID Buffer,
			       IN OUT PULONG BufferSize)
{
    IO_STATUS_BLOCK Iosb;
    LARGE_INTEGER ByteOffset;
    NTSTATUS Status;

    //
    // Clean up the I/O Status block and read from byte 0
    //
    RtlZeroMemory(&Iosb, sizeof(Iosb));
    RtlZeroMemory(&ByteOffset, sizeof(ByteOffset));

    //
    // Try to read the data
    //
    Status = NtReadFile(Keyboard, Event, NULL, NULL, &Iosb,
			Buffer, *BufferSize, &ByteOffset, NULL);

    //
    // Check if data is pending
    //
    if (Status == STATUS_PENDING) {
	//
	// Wait on the data to be read
	//
	Status = NtWaitForSingleObject(Event, TRUE, NULL);
    }

    //
    // Return status and how much data was read
    //
    *BufferSize = (ULONG) Iosb.Information;
    return Status;
}

static VOID SmGetKeyboardInput(IN HANDLE Keyboard,
			       IN HANDLE Event)
{
    KEYBOARD_INPUT_DATA KeyboardData[8];
    KBD_RECORD kbd_rec;
    ULONG BufferLength;

    while (TRUE) {
	BufferLength = sizeof(KeyboardData);
	NTSTATUS Status = SmWaitForInput(Keyboard, Event, &KeyboardData, &BufferLength);
	if (!NT_SUCCESS(Status)) {
	    SmPrint("\nUnable to read keyboard input. Status = 0x%x\n", Status);
	    break;
	};
	for (ULONG i = 0; i < BufferLength / sizeof(KEYBOARD_INPUT_DATA); i++) {
	    IntTranslateKey(&KeyboardData[i], &kbd_rec);
	    if (kbd_rec.bKeyDown) {
		CHAR c = kbd_rec.AsciiChar;
		SmPrint("%c", c);
	    }
	}
    }
}

static NTSTATUS SmMountDrives(OUT PMOUNTMGR_MOUNT_POINTS MountPoints,
			      IN ULONG BufferLength)
{
    NTSTATUS Status = SmLoadDriver("mountmgr");
    if (!NT_SUCCESS(Status)) {
	return Status;
    }
    SmPrint("Mounting drives...\n");
    UNICODE_STRING MountmgrDevice = RTL_CONSTANT_STRING(MOUNTMGR_DEVICE_NAME);
    OBJECT_ATTRIBUTES ObjAttr;
    InitializeObjectAttributes(&ObjAttr, &MountmgrDevice,
			       OBJ_CASE_INSENSITIVE, NULL, NULL);
    HANDLE MountmgrHandle = NULL;
    IO_STATUS_BLOCK IoStatus;
    Status = NtOpenFile(&MountmgrHandle, FILE_GENERIC_READ | FILE_GENERIC_WRITE,
			&ObjAttr, &IoStatus, FILE_SHARE_READ | FILE_SHARE_WRITE,
			FILE_SYNCHRONOUS_IO_NONALERT);
    if (!NT_SUCCESS(Status)) {
	SmPrint("Failed to open mount manager device. Error = 0x%x\n", Status);
	return Status;
    }

    Status = NtDeviceIoControlFile(MountmgrHandle,
				   NULL, NULL, NULL, &IoStatus,
				   IOCTL_MOUNTMGR_AUTO_DL_ASSIGNMENTS,
				   NULL, 0, NULL, 0);
    if (!NT_SUCCESS(Status)) {
	SmPrint("Failed to assign drive letters. Error = 0x%x\n", Status);
	goto out;
    }

    RtlZeroMemory(MountPoints, BufferLength);

    Status = NtDeviceIoControlFile(MountmgrHandle,
				   NULL, NULL, NULL,
				   &IoStatus,
				   IOCTL_MOUNTMGR_QUERY_POINTS,
				   MountPoints, BufferLength,
				   MountPoints, BufferLength);
    if (!NT_SUCCESS(Status)) {
	SmPrint("Failed to query mount points. Error = 0x%x\n", Status);
	goto out;
    }

    if (!MountPoints->NumberOfMountPoints) {
	SmPrint("No drives mounted.\n");
	Status = STATUS_NOT_FOUND;
	goto out;
    }

    for (ULONG i = 0; i < MountPoints->NumberOfMountPoints; i++) {
	PMOUNTMGR_MOUNT_POINT Mountpoint = &MountPoints->MountPoints[i];
	UNICODE_STRING SymbolicLink = {
	    .Buffer = (PWSTR)((PCHAR)MountPoints +
			      Mountpoint->SymbolicLinkNameOffset),
	    .Length = Mountpoint->SymbolicLinkNameLength,
	    .MaximumLength = Mountpoint->SymbolicLinkNameLength
	};
	UNICODE_STRING DeviceName = {
	    .Buffer = (PWSTR)((PCHAR)MountPoints +
			      Mountpoint->DeviceNameOffset),
	    .Length = Mountpoint->DeviceNameLength,
	    .MaximumLength = Mountpoint->DeviceNameLength
	};
	SmPrint("Mounted %wZ on %wZ\n", &DeviceName, &SymbolicLink);
    }
    Status = STATUS_SUCCESS;

out:
    NtClose(MountmgrHandle);
    return Status;
}

NTSTATUS SmStartCommandPrompt()
{
    PRTL_USER_PROCESS_PARAMETERS ProcessParams;
    RTL_USER_PROCESS_INFORMATION ProcessInfo = { 0 };
    WCHAR ProcessEnv[2] = { 0, 0 };

    UNICODE_STRING ImagePath;
    RtlInitUnicodeString(&ImagePath, L"\\??\\BootModules\\ntcmd.exe");

    NTSTATUS Status = RtlCreateProcessParameters(&ProcessParams, &ImagePath, NULL,
						 NULL, NULL, ProcessEnv, NULL, NULL,
						 NULL, NULL);
    if (!NT_SUCCESS(Status)) {
	SmPrint("RtlCreateProcessParameters failed with status 0x%x\n", Status);
	return STATUS_UNSUCCESSFUL;
    }

    Status = RtlCreateUserProcess(&ImagePath, OBJ_CASE_INSENSITIVE,
				  ProcessParams, NULL, NULL, NULL, FALSE,
				  0, 0, &ProcessInfo);
    if (!NT_SUCCESS(Status)) {
	SmPrint("RtlCreateUserProcess failed with status 0x%x\n", Status);
	return STATUS_UNSUCCESSFUL;
    }

    Status = NtResumeThread(ProcessInfo.ThreadHandle, NULL);
    if (!NT_SUCCESS(Status)) {
	SmPrint("NtResumeThread failed with status 0x%x\n", Status);
	return STATUS_UNSUCCESSFUL;
    }

    Status = NtWaitForSingleObject(ProcessInfo.ProcessHandle, FALSE, NULL);
    if (!NT_SUCCESS(Status)) {
	SmPrint("Failed to wait for termination of process %wZ (status 0x%08x).\n",
		&ImagePath, Status);
	return STATUS_SUCCESS;
    }

    PROCESS_BASIC_INFORMATION BasicInfo;
    ULONG ReturnLength;

    Status = NtQueryInformationProcess(ProcessInfo.ProcessHandle,
				       ProcessBasicInformation,
				       &BasicInfo,
				       sizeof(BasicInfo),
				       &ReturnLength);

    if (!NT_SUCCESS(Status)) {
	SmPrint("Failed to query basic information for process %wZ (status 0x%08x).\n",
		&ImagePath, Status);
	return STATUS_SUCCESS;
    }

    SmPrint("Process %wZ terminated with exit status 0x%08x.\n",
	    &ImagePath, BasicInfo.ExitStatus);
    NtClose(ProcessInfo.ThreadHandle);
    NtClose(ProcessInfo.ProcessHandle);
    return STATUS_SUCCESS;
}

static VOID SmCreateSymbolicLink(IN PCWSTR SymbolicLinkName,
				 IN PCUNICODE_STRING LinkTarget)
{
    UNICODE_STRING SymbolicLinkNameU;
    RtlInitUnicodeString(&SymbolicLinkNameU, SymbolicLinkName);
    OBJECT_ATTRIBUTES ObjectAttributes;
    InitializeObjectAttributes(&ObjectAttributes, &SymbolicLinkNameU,
			       OBJ_PERMANENT | OBJ_CASE_INSENSITIVE,
			       NULL, NULL);
    HANDLE Handle;
    NTSTATUS Status = NtCreateSymbolicLinkObject(&Handle, SYMBOLIC_LINK_ALL_ACCESS,
						 &ObjectAttributes, LinkTarget);
    if (NT_SUCCESS(Status)) {
	NtClose(Handle);
    } else {
	SmPrint("Failed to create symbolic link %wZ. Error = 0x%x\n",
		&SymbolicLinkNameU, Status);
    }
}

static VOID SmCreateDosDevicesSymlink(IN PWSTR SymbolicLinkName)
{
    UNICODE_STRING PathName = RTL_CONSTANT_STRING(L"\\??");
    SmCreateSymbolicLink(SymbolicLinkName, &PathName);
}

static VOID SmCreateSystemRootSymlink(IN PCUNICODE_STRING MountTarget,
				      IN PCWSTR SystemRoot)
{
    UNICODE_STRING LinkTarget;
    ULONG MountTargetLength;
    ULONG SystemRootLength;
    ULONG TargetLength;
    BOOLEAN NeedsSeparator;

    if (!MountTarget || !MountTarget->Buffer || !SystemRoot) {
	return;
    }

    MountTargetLength = MountTarget->Length / sizeof(WCHAR);
    SystemRootLength = (ULONG)wcslen(SystemRoot);
    while (MountTargetLength > 0 && MountTarget->Buffer[MountTargetLength - 1] == L'\\') {
	MountTargetLength--;
    }
    while (SystemRootLength > 1 && SystemRoot[SystemRootLength - 1] == L'\\') {
	SystemRootLength--;
    }
    if (MountTargetLength == 0 || SystemRootLength == 0) {
	return;
    }

    NeedsSeparator = SystemRoot[0] != L'\\';
    TargetLength = MountTargetLength + SystemRootLength + (NeedsSeparator ? 1 : 0);
    if (TargetLength >= UNICODE_STRING_MAX_CHARS) {
	SmPrint("System root symbolic link target is too long.\n");
	return;
    }

    LinkTarget.Buffer = SmAllocatePool((TargetLength + 1) * sizeof(WCHAR));
    if (!LinkTarget.Buffer) {
	SmPrint("Failed to allocate system root symbolic link target.\n");
	return;
    }
    LinkTarget.Length = (USHORT)(TargetLength * sizeof(WCHAR));
    LinkTarget.MaximumLength = (USHORT)((TargetLength + 1) * sizeof(WCHAR));

    RtlCopyMemory(LinkTarget.Buffer, MountTarget->Buffer,
		  MountTargetLength * sizeof(WCHAR));
    if (NeedsSeparator) {
	LinkTarget.Buffer[MountTargetLength++] = L'\\';
    }
    RtlCopyMemory(&LinkTarget.Buffer[MountTargetLength], SystemRoot,
		  SystemRootLength * sizeof(WCHAR));
    LinkTarget.Buffer[TargetLength] = UNICODE_NULL;

    SmCreateSymbolicLink(L"\\SystemRoot", &LinkTarget);
    SmFreePool(LinkTarget.Buffer);
}

NTAPI VOID NtProcessStartup(PPEB Peb)
{
    ULONGLONG MountPointsBuffer[64 * 1024 / sizeof(ULONGLONG)];
    PMOUNTMGR_MOUNT_POINTS MountPoints = (PVOID)MountPointsBuffer;
    CHAR BootDrive = '\0';
    UNICODE_STRING MountTarget;
    WCHAR SystemRoot[SM_SYSTEM_ROOT_MAX_LENGTH];
    NTSTATUS Status;

    SmPrint("%s\n", SMSS_BANNER);
    SmCreateDosDevicesSymlink(L"\\DosDevices");
    SmCreateDosDevicesSymlink(L"\\GLOBAL??");
    SmInitRegistry();
    SmInitHardwareDatabase();
    Status = SmMountDrives(MountPoints, sizeof(MountPointsBuffer));
    if (!NT_SUCCESS(Status)) {
	goto ntcmd;
    }

    Status = SmSearchSystemRoot(MountPoints, &BootDrive, &MountTarget, SystemRoot,
				ARRAYSIZE(SystemRoot));
    if (NT_SUCCESS(Status)) {
	UNICODE_STRING SystemRootString;

	RtlInitUnicodeString(&SystemRootString, SystemRoot);
	SmPrint("Found boot.ini on drive %c. System root is %wZ\n",
		BootDrive, &SystemRootString);
	SmCreateSystemRootSymlink(&MountTarget, SystemRoot);
    } else if (Status == STATUS_NOT_FOUND) {
	SmPrint("No valid boot.ini found on mounted drives.\n");
	goto ntcmd;
    } else {
	SmPrint("Failed to search for boot.ini. Error = 0x%x\n", Status);
	goto ntcmd;
    }

    /* Ask the NT Executive to switch to the newly found system root. */
    SYSTEM_ROOT_INFORMATION SystemRootInfo = { 0 };
    UNICODE_STRING DosSystemRoot;
    ULONG SystemRootLength = (ULONG)wcslen(SystemRoot);

    if (SystemRootLength == 0 || SystemRoot[0] != L'\\' ||
	SystemRootLength + 2 >= ARRAYSIZE(SystemRootInfo.SystemRoot)) {
	SmPrint("System root path is invalid or too long.\n");
	goto ntcmd;
    }
    SystemRootInfo.SystemRoot[0] = (WCHAR)BootDrive;
    SystemRootInfo.SystemRoot[1] = L':';
    RtlCopyMemory(&SystemRootInfo.SystemRoot[2], SystemRoot,
		  (SystemRootLength + 1) * sizeof(WCHAR));
    RtlInitUnicodeString(&DosSystemRoot, SystemRootInfo.SystemRoot);
    Status = NtSetSystemInformation(SystemRootInformation, &SystemRootInfo,
				    sizeof(SystemRootInfo));
    if (!NT_SUCCESS(Status)) {
	SmPrint("Failed to set system root to %wZ. Error = 0x%x\n", &DosSystemRoot,
		Status);
	goto ntcmd;
    }

    /* Now that we have switched to the newly mounted system root, make sure our
     * DLL search path is updated, so our child processes will inherit this DLL path. */
    PUNICODE_STRING DllPath = &Peb->ProcessParameters->DllPath;
    ULONG DllPathBufferSize = DllPath->Length + sizeof(WCHAR) +
			      DosSystemRoot.Length + sizeof(L"\\base");
    if (DllPathBufferSize > UNICODE_STRING_MAX_BYTES) {
	SmPrint("DLL search path is too long.\n");
	goto ntcmd;
    }

    PWSTR DllPathBuffer = SmAllocatePool(DllPathBufferSize);
    if (!DllPathBuffer) {
	SmPrint("Failed to allocate DLL search path.\n");
	goto ntcmd;
    }

    UNICODE_STRING NewDllPath;
    RtlInitEmptyUnicodeString(&NewDllPath, DllPathBuffer,
			       (USHORT)DllPathBufferSize);
    Status = RtlAppendUnicodeStringToString(&NewDllPath, DllPath);
    if (NT_SUCCESS(Status)) {
	Status = RtlAppendUnicodeToString(&NewDllPath, L";");
    }
    if (NT_SUCCESS(Status)) {
	Status = RtlAppendUnicodeStringToString(&NewDllPath, &DosSystemRoot);
    }
    if (NT_SUCCESS(Status)) {
	Status = RtlAppendUnicodeToString(&NewDllPath, L"\\base");
    }
    if (!NT_SUCCESS(Status)) {
	SmPrint("Failed to build DLL search path. Error = 0x%x\n", Status);
	SmFreePool(DllPathBuffer);
	goto ntcmd;
    }
    *DllPath = NewDllPath;

    Status = SmReinitHardware();
    if (!NT_SUCCESS(Status)) {
	SmPrint("Failed to reinitialize hardware. Error = 0x%x\n", Status);
	goto ntcmd;
    }

    Status = SmInitSystemConfig();
    if (!NT_SUCCESS(Status)) {
	SmPrint("Failed to initialize system configuration. Error = 0x%x\n", Status);
	goto ntcmd;
    }

    Status = SmApiPortInitialize();
    if (!NT_SUCCESS(Status)) {
	SmPrint("Failed to initialize Session Manager API port. Error = 0x%x\n",
		Status);
	goto ntcmd;
    }

    HANDLE SubsystemProcess = NULL;
    Status = SmLoadSubsystems(0, &SubsystemProcess);
    if (!NT_SUCCESS(Status)) {
	SmPrint("Failed to load subsystems. Error = 0x%x\n", Status);
	goto ntcmd;
    }

    Status = NtWaitForSingleObject(SubsystemProcess, FALSE, NULL);
    if (!NT_SUCCESS(Status)) {
	SmPrint("Failed to wait for subsystem process termination. Error = 0x%x\n", Status);
	goto ntcmd;
    }

    PROCESS_BASIC_INFORMATION BasicInfo;
    ULONG ReturnLength;
    Status = NtQueryInformationProcess(SubsystemProcess,
				       ProcessBasicInformation,
				       &BasicInfo,
				       sizeof(BasicInfo),
				       &ReturnLength);
    if (!NT_SUCCESS(Status)) {
	SmPrint("Subsystem process terminated, but failed to query exit "
		"status (status 0x%08x).\n",
		Status);
    } else {
	SmPrint("Subsystem process terminated with exit status 0x%08x.\n",
		BasicInfo.ExitStatus);
    }
    NtClose(SubsystemProcess);
    goto ntcmd;

ntcmd:
    SmPrint("\n");

    while (TRUE) {
	NTSTATUS Status = SmStartCommandPrompt();
	if (!NT_SUCCESS(Status)) {
	    SmPrint("Failed to launch native command prompt (status 0x%08x). System halted.\n",
		    Status);
	    goto Loop;
	} else {
	    SmPrint("\n");
	}
    }

Loop:
    while (1);
}
