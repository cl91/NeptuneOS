/*++

Copyright (c) 2026  Dr. Chang Liu, PhD.

Module Name:

    conhost.c

Abstract:

    Keyboard input and text rendering for the console driver process.

--*/

#include <nt.h>
#include <ntddkbd.h>
#include <conhost.h>

#define CONHOST_KEYBOARD_BUFFER_SIZE 32

static PCONHOST_OPERATIONS ConhostOperations;
static PVOID ConhostHost;
static HANDLE ConhostKeyboard;
static BOOLEAN ConhostStopping;

static NTAPI VOID ConhostInputLoop(VOID);
static NTAPI NTSTATUS ConhostWriteText(IN ULONG ScreenId, IN PCSTR Text, IN ULONG Length);
static NTAPI VOID ConhostShutdown(VOID);

static VOID ConhostDelay(VOID)
{
    LARGE_INTEGER Delay;

    Delay.QuadPart = -1000000LL;
    NtDelayExecution(FALSE, &Delay);
}

static NTSTATUS ConhostOpenKeyboard(VOID)
{
    UNICODE_STRING DeviceName = RTL_CONSTANT_STRING(L"\\Device\\KeyboardClass0");
    OBJECT_ATTRIBUTES ObjectAttributes;
    IO_STATUS_BLOCK IoStatus;
    HANDLE Keyboard;
    NTSTATUS Status;

    if (ConhostKeyboard)
	return STATUS_SUCCESS;
    InitializeObjectAttributes(&ObjectAttributes, &DeviceName, OBJ_CASE_INSENSITIVE, NULL,
			       NULL);
    Status = NtOpenFile(&Keyboard, FILE_READ_DATA | SYNCHRONIZE, &ObjectAttributes,
			&IoStatus, FILE_SHARE_READ | FILE_SHARE_WRITE,
			FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE);
    if (NT_SUCCESS(Status))
	ConhostKeyboard = Keyboard;
    return Status;
}

static VOID ConhostInjectCharacter(IN CHAR Character)
{
    UCHAR Byte = (UCHAR)Character;

    if (ConhostOperations->InjectInput)
	ConhostOperations->InjectInput(ConhostHost, &Byte, sizeof(Byte));
}

static VOID ConhostTranslateKey(IN PKEYBOARD_INPUT_DATA Input, IN OUT PBOOLEAN Shifted)
{
    static const CHAR NumberRow[] = "1234567890";
    static const CHAR UpperRow[] = "qwertyuiop";
    static const CHAR HomeRow[] = "asdfghjkl";
    static const CHAR BottomRow[] = "zxcvbnm";
    CHAR Character = 0;

    if (Input->Flags & KEY_BREAK) {
	if (Input->MakeCode == 0x2A || Input->MakeCode == 0x36)
	    *Shifted = FALSE;
	return;
    }
    if (Input->MakeCode == 0x2A || Input->MakeCode == 0x36) {
	*Shifted = TRUE;
	return;
    }

    if (Input->MakeCode >= 0x02 && Input->MakeCode <= 0x0B)
	Character = NumberRow[Input->MakeCode - 0x02];
    else if (Input->MakeCode >= 0x10 && Input->MakeCode <= 0x19)
	Character = UpperRow[Input->MakeCode - 0x10];
    else if (Input->MakeCode >= 0x1E && Input->MakeCode <= 0x26)
	Character = HomeRow[Input->MakeCode - 0x1E];
    else if (Input->MakeCode >= 0x2C && Input->MakeCode <= 0x32)
	Character = BottomRow[Input->MakeCode - 0x2C];
    else if (Input->MakeCode == 0x39)
	Character = ' ';
    else if (Input->MakeCode == 0x1C)
	Character = '\r';
    else if (Input->MakeCode == 0x0E)
	Character = '\b';
    else if (Input->MakeCode == 0x0F)
	Character = '\t';

    if (Character >= 'a' && Character <= 'z' && *Shifted)
	Character -= 'a' - 'A';
    if (Character)
	ConhostInjectCharacter(Character);
}

static NTSTATUS ConhostReadKeyboard(VOID)
{
    KEYBOARD_INPUT_DATA Input[CONHOST_KEYBOARD_BUFFER_SIZE];
    IO_STATUS_BLOCK IoStatus;
    NTSTATUS Status;
    ULONG Count, Index;
    BOOLEAN Shifted = FALSE;

    Status = NtReadFile(ConhostKeyboard, NULL, NULL, NULL, &IoStatus, Input,
			sizeof(Input), NULL, NULL);
    if (Status == STATUS_PENDING) {
	Status = NtWaitForSingleObject(ConhostKeyboard, FALSE, NULL);
	if (NT_SUCCESS(Status))
	    Status = IoStatus.Status;
    }
    if (!NT_SUCCESS(Status))
	return Status;

    Count = IoStatus.Information / sizeof(KEYBOARD_INPUT_DATA);
    for (Index = 0; Index < Count; Index++)
	ConhostTranslateKey(&Input[Index], &Shifted);
    return STATUS_SUCCESS;
}

NTAPI NTSTATUS ConhostInitialize(IN PCONHOST_OPERATIONS Operations, IN PVOID Host)
{
    if (!Operations || !Operations->InjectInput)
	return STATUS_INVALID_PARAMETER;
    ConhostOperations = Operations;
    ConhostHost = Host;
    ConhostStopping = FALSE;
    Operations->InputLoop = ConhostInputLoop;
    Operations->WriteText = ConhostWriteText;
    Operations->Shutdown = ConhostShutdown;
    return STATUS_SUCCESS;
}

static NTAPI VOID ConhostInputLoop(VOID)
{
    NTSTATUS Status;

    while (!ConhostStopping) {
	Status = ConhostOpenKeyboard();
	if (!NT_SUCCESS(Status)) {
	    ConhostDelay();
	    continue;
	}
	Status = ConhostReadKeyboard();
	if (!NT_SUCCESS(Status) && Status != STATUS_CANCELLED) {
	    NtClose(ConhostKeyboard);
	    ConhostKeyboard = NULL;
	    ConhostDelay();
	}
    }
}

static NTAPI NTSTATUS ConhostWriteText(IN ULONG ScreenId, IN PCSTR Text, IN ULONG Length)
{
    PCHAR Buffer;
    NTSTATUS Status;

    UNREFERENCED_PARAMETER(ScreenId);

    if (!Length)
	return STATUS_SUCCESS;
    Buffer = RtlAllocateHeap(RtlGetProcessHeap(), 0, Length + 1);
    if (!Buffer)
	return STATUS_NO_MEMORY;
    RtlCopyMemory(Buffer, Text, Length);
    Buffer[Length] = '\0';
    Status = NtDisplayStringA(Buffer);
    RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    return Status;
}

static NTAPI VOID ConhostShutdown(VOID)
{
    ConhostStopping = TRUE;
    if (ConhostKeyboard) {
	NtClose(ConhostKeyboard);
	ConhostKeyboard = NULL;
    }
}

NTAPI BOOLEAN DllMain(IN PVOID Module, IN ULONG Reason, IN OPTIONAL PVOID Reserved)
{
    UNREFERENCED_PARAMETER(Module);
    UNREFERENCED_PARAMETER(Reason);
    UNREFERENCED_PARAMETER(Reserved);
    return TRUE;
}
