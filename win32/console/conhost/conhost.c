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
static BOOLEAN ConhostLeftShift;
static BOOLEAN ConhostRightShift;
static BOOLEAN ConhostCapsLock;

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

static VOID ConhostTranslateKey(IN PKEYBOARD_INPUT_DATA Input)
{
    static const CHAR KeyMap[0x3A][2] = {
	[0x01] = { 0x1B, 0x1B },
	[0x02] = { '1', '!' },
	[0x03] = { '2', '@' },
	[0x04] = { '3', '#' },
	[0x05] = { '4', '$' },
	[0x06] = { '5', '%' },
	[0x07] = { '6', '^' },
	[0x08] = { '7', '&' },
	[0x09] = { '8', '*' },
	[0x0A] = { '9', '(' },
	[0x0B] = { '0', ')' },
	[0x0C] = { '-', '_' },
	[0x0D] = { '=', '+' },
	[0x0E] = { '\b', '\b' },
	[0x0F] = { '\t', '\t' },
	[0x10] = { 'q', 'Q' },
	[0x11] = { 'w', 'W' },
	[0x12] = { 'e', 'E' },
	[0x13] = { 'r', 'R' },
	[0x14] = { 't', 'T' },
	[0x15] = { 'y', 'Y' },
	[0x16] = { 'u', 'U' },
	[0x17] = { 'i', 'I' },
	[0x18] = { 'o', 'O' },
	[0x19] = { 'p', 'P' },
	[0x1A] = { '[', '{' },
	[0x1B] = { ']', '}' },
	[0x1C] = { '\r', '\r' },
	[0x1E] = { 'a', 'A' },
	[0x1F] = { 's', 'S' },
	[0x20] = { 'd', 'D' },
	[0x21] = { 'f', 'F' },
	[0x22] = { 'g', 'G' },
	[0x23] = { 'h', 'H' },
	[0x24] = { 'j', 'J' },
	[0x25] = { 'k', 'K' },
	[0x26] = { 'l', 'L' },
	[0x27] = { ';', ':' },
	[0x28] = { '\'', '"' },
	[0x29] = { '`', '~' },
	[0x2B] = { '\\', '|' },
	[0x2C] = { 'z', 'Z' },
	[0x2D] = { 'x', 'X' },
	[0x2E] = { 'c', 'C' },
	[0x2F] = { 'v', 'V' },
	[0x30] = { 'b', 'B' },
	[0x31] = { 'n', 'N' },
	[0x32] = { 'm', 'M' },
	[0x33] = { ',', '<' },
	[0x34] = { '.', '>' },
	[0x35] = { '/', '?' },
	[0x39] = { ' ', ' ' },
    };
    USHORT MakeCode = Input->MakeCode;
    BOOLEAN KeyBreak = !!(Input->Flags & KEY_BREAK);
    BOOLEAN Shifted = ConhostLeftShift || ConhostRightShift;
    BOOLEAN IsLetter;
    CHAR Character;

    if (MakeCode == 0x2A && !(Input->Flags & KEY_E0)) {
	ConhostLeftShift = !KeyBreak;
	return;
    }
    if (MakeCode == 0x36 && !(Input->Flags & KEY_E0)) {
	ConhostRightShift = !KeyBreak;
	return;
    }
    if (MakeCode == 0x3A) {
	if (!KeyBreak)
	    ConhostCapsLock = !ConhostCapsLock;
	return;
    }
    if (KeyBreak)
	return;

    IsLetter = (MakeCode >= 0x10 && MakeCode <= 0x19) ||
	       (MakeCode >= 0x1E && MakeCode <= 0x26) ||
	       (MakeCode >= 0x2C && MakeCode <= 0x32);
    if (ConhostCapsLock && IsLetter)
	Shifted = !Shifted;

    Character = MakeCode < ARRAYSIZE(KeyMap) ? KeyMap[MakeCode][Shifted] : 0;
    if (Character)
	ConhostInjectCharacter(Character);
}

static NTSTATUS ConhostReadKeyboard(VOID)
{
    KEYBOARD_INPUT_DATA Input[CONHOST_KEYBOARD_BUFFER_SIZE];
    IO_STATUS_BLOCK IoStatus;
    NTSTATUS Status;
    ULONG Count, Index;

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
	ConhostTranslateKey(&Input[Index]);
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
